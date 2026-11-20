import { lazy, Suspense, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import {
  Activity,
  Crosshair,
  Rocket,
  ShieldAlert,
  Target,
} from "lucide-react";
import { campaignsApi } from "@/api/campaigns";
import { findingsApi } from "@/api/findings";
import { systemApi } from "@/api/system";
import { PageHeader } from "@/components/layout/PageHeader";
import { Panel } from "@/components/ui/Panel";
import { Stat } from "@/components/ui/Stat";
import { Button } from "@/components/ui/Button";
import { StatusBadge } from "@/components/ui/StatusBadge";
import { LoadingState, ErrorState, EmptyState } from "@/components/ui/States";
import { RecentFindingsFeed } from "@/components/findings/RecentFindingsFeed";
import { FindingDrawer } from "@/components/findings/FindingDrawer";
import { ModelRoutingPanel } from "@/components/routing/ModelRoutingPanel";
import { formatRelative } from "@/lib/format";
import type { Campaign, Vulnerability } from "@/types";

// Recharts is heavy (~500KB) — load it only when the dashboard mounts.
const SeverityDonut = lazy(() =>
  import("@/components/findings/SeverityDonut").then((m) => ({
    default: m.SeverityDonut,
  })),
);

// Canvas knowledge graph — lazy so it never blocks first paint of the KPIs.
const KnowledgeGraphPanel = lazy(() =>
  import("@/components/knowledge/KnowledgeGraph").then((m) => ({
    default: m.KnowledgeGraphPanel,
  })),
);

export function DashboardPage() {
  const [selected, setSelected] = useState<Vulnerability | null>(null);

  const campaignsQuery = useQuery({
    queryKey: ["campaigns"],
    queryFn: campaignsApi.list,
    refetchInterval: 10_000,
  });
  const targetsQuery = useQuery({
    queryKey: ["targets"],
    queryFn: systemApi.targets,
  });
  const recentFindingsQuery = useQuery({
    queryKey: ["findings", "recent"],
    queryFn: () => findingsApi.list({ limit: 8 }),
    refetchInterval: 10_000,
  });

  if (campaignsQuery.isLoading)
    return <LoadingState label="LOADING MISSION CONTROL" />;
  if (campaignsQuery.isError) return <ErrorState />;

  const campaigns = campaignsQuery.data ?? [];
  const live = campaigns.filter((c) => c.status === "live");
  const totals = aggregate(campaigns);

  return (
    <div>
      <PageHeader
        title="Mission Control"
        subtitle="Operational overview of all active and completed campaigns"
        actions={
          <Link to="/launch">
            <Button variant="primary" size="sm">
              <Rocket className="h-4 w-4" />
              Launch
            </Button>
          </Link>
        }
      />

      {/* KPI row */}
      <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
        <Stat
          label="Critical Vulns"
          value={totals.critical}
          accent="var(--sev-critical)"
          hint={`${totals.open} open total`}
        />
        <Stat
          label="Active Campaigns"
          value={live.length}
          accent="var(--green)"
          hint={`${campaigns.length} total`}
        />
        <Stat
          label="Campaigns Total"
          value={campaigns.length}
          accent="var(--cyan)"
        />
        <Stat
          label="Targets"
          value={targetsQuery.data?.length ?? "—"}
          accent="var(--amber)"
        />
      </div>

      {/* Knowledge graph — agents · skills · tools · self-learned lessons */}
      <div className="mt-6">
        <Suspense
          fallback={
            <div className="flex h-[560px] items-center justify-center rounded-hud border border-border bg-surface">
              <LoadingState label="MAPPING KNOWLEDGE" />
            </div>
          }
        >
          <KnowledgeGraphPanel />
        </Suspense>
      </div>

      {/* Adaptive model routing — best free model learned per tech stack */}
      <div className="mt-6">
        <ModelRoutingPanel />
      </div>

      <div className="mt-6 grid grid-cols-1 gap-6 xl:grid-cols-3">
        {/* Recent campaigns */}
        <Panel label="RECENT CAMPAIGNS" className="xl:col-span-2">
          {campaigns.length === 0 ? (
            <EmptyState
              icon={<Crosshair className="h-8 w-8" />}
              title="NO CAMPAIGNS YET"
              message="Launch a new assessment to populate Mission Control."
            />
          ) : (
            <ul className="divide-y divide-border">
              {campaigns.slice(0, 6).map((c) => (
                <CampaignRow key={c.id} campaign={c} />
              ))}
            </ul>
          )}
        </Panel>

        {/* Severity donut */}
        <Panel label="SEVERITY BREAKDOWN">
          <Suspense fallback={<LoadingState label="LOADING CHART" />}>
            <SeverityDonut counts={totals} />
          </Suspense>
        </Panel>
      </div>

      <div className="mt-6 grid grid-cols-1 gap-6 xl:grid-cols-3">
        {/* Live ops */}
        <Panel label="LIVE OPERATIONS">
          {live.length === 0 ? (
            <EmptyState
              icon={<Activity className="h-8 w-8" />}
              title="NO LIVE CAMPAIGNS"
              message="Active assessments stream here in real time."
            />
          ) : (
            <ul className="divide-y divide-border">
              {live.map((c) => (
                <CampaignRow key={c.id} campaign={c} />
              ))}
            </ul>
          )}
        </Panel>

        {/* Recent findings feed */}
        <Panel
          label="RECENT FINDINGS"
          className="xl:col-span-2"
          action={
            <Link
              to="/findings"
              className="font-mono text-[0.625rem] uppercase tracking-widest text-text-muted hover:text-cyan"
            >
              View all →
            </Link>
          }
        >
          {recentFindingsQuery.isLoading ? (
            <LoadingState />
          ) : (
            <RecentFindingsFeed
              findings={recentFindingsQuery.data?.items ?? []}
              onSelect={setSelected}
              emptyHint="Findings discovered by the AI agents appear here."
            />
          )}
        </Panel>
      </div>

      <FindingDrawer finding={selected} onClose={() => setSelected(null)} />
    </div>
  );
}

function CampaignRow({ campaign }: { campaign: Campaign }) {
  return (
    <li>
      <Link
        to={`/campaigns/${campaign.id}`}
        className="flex items-center gap-4 px-4 py-3 transition-colors hover:bg-surface-alt focus-visible:bg-surface-alt"
      >
        <span className="flex items-center gap-2">
          {campaign.status === "live" ? (
            <span className="live-dot animate-pulse-live" />
          ) : (
            <Target className="h-4 w-4 text-text-muted" />
          )}
        </span>
        <div className="min-w-0 flex-1">
          <p className="truncate font-display text-sm uppercase tracking-wide text-text-primary">
            {campaign.target_host || campaign.target_ip || campaign.id}
          </p>
          <p className="font-mono text-xs text-text-muted">
            {campaign.methodology || "—"} · {formatRelative(campaign.created_at)}
          </p>
        </div>
        <ShieldAlert className="h-4 w-4 text-amber" />
        <span className="w-8 text-right font-mono text-sm text-amber">
          {campaign.open_vulns}
        </span>
        <StatusBadge status={campaign.status} kind="campaign" />
      </Link>
    </li>
  );
}

function aggregate(campaigns: Campaign[]) {
  const acc = {
    total: 0,
    open: 0,
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    info: 0,
  };
  for (const c of campaigns) {
    acc.total += c.stats.total_findings;
    acc.open += c.open_vulns;
    acc.critical += c.stats.critical;
    acc.high += c.stats.high;
    acc.medium += c.stats.medium;
    acc.low += c.stats.low;
    acc.info += c.stats.info;
  }
  return acc;
}
