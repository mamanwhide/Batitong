import { Suspense, lazy, useEffect, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useParams, useNavigate, Link } from "react-router-dom";
import { FileText, Square, Play, Trash2 } from "lucide-react";
import { campaignsApi } from "@/api/campaigns";
import { PageHeader } from "@/components/layout/PageHeader";
import { Panel } from "@/components/ui/Panel";
import { Stat } from "@/components/ui/Stat";
import { Button } from "@/components/ui/Button";
import { BackLink } from "@/components/ui/BackLink";
import { InfoRow } from "@/components/ui/InfoRow";
import { ConfirmDialog } from "@/components/ui/ConfirmDialog";
import { Tabs } from "@/components/ui/Tabs";
import { LoadingState, ErrorState } from "@/components/ui/States";
import { SeverityDonut } from "@/components/findings/SeverityDonut";
import { FindingsTable } from "@/components/findings/FindingsTable";
import { FindingDrawer } from "@/components/findings/FindingDrawer";
import { LiveBadge } from "@/components/campaign/LiveBadge";
import { LiveFindingsFeed } from "@/components/campaign/LiveFindingsFeed";
import { EvidenceGallery } from "@/components/campaign/EvidenceGallery";
import { subscribeTerminal } from "@/api/terminal";
import { mobileApi } from "@/api/mobile";
import { useNotifications } from "@/store/notifications";
import { renderMarkdown } from "@/lib/markdown";
import { formatDate, formatDuration } from "@/lib/format";
import type { Vulnerability } from "@/types";

// Heavy, lazily-loaded visual libraries (xterm / react-flow) — kept out of the
// main bundle and only fetched when the campaign detail route renders them.
const TerminalPanel = lazy(() =>
  import("@/components/campaign/TerminalPanel").then((m) => ({
    default: m.TerminalPanel,
  })),
);
const InfraGraph = lazy(() =>
  import("@/components/infra/InfraGraph").then((m) => ({
    default: m.InfraGraph,
  })),
);

// Live ADB device mirror — only pulled in when a device is connected during a
// live (Android) campaign, so its screenshot pollers never run otherwise.
const MobileDeviceMirror = lazy(() =>
  import("@/components/mobile/MobileDeviceMirror").then((m) => ({
    default: m.MobileDeviceMirror,
  })),
);

type TabKey = "findings" | "infrastructure" | "evidence" | "mobile";

export function CampaignDetailPage() {
  const { id = "" } = useParams();
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const pushNote = useNotifications((s) => s.push);
  const [selected, setSelected] = useState<Vulnerability | null>(null);
  const [tab, setTab] = useState<TabKey>("findings");
  const [confirm, setConfirm] = useState<null | "stop" | "delete">(null);

  const campaignQuery = useQuery({
    queryKey: ["campaign", id],
    queryFn: () => campaignsApi.get(id),
    refetchInterval: (q) => (q.state.data?.status === "live" ? 5_000 : false),
  });

  const isLive = campaignQuery.data?.status === "live";

  // Refresh the campaign header AND every nested tab (findings, infra, evidence,
  // loot, access, commands). Stopping/resuming flips the live poll off, so
  // without this the tabs would freeze on their last pre-action snapshot.
  const invalidateCampaign = () => {
    for (const key of [
      ["campaign", id],
      ["campaigns"],
      ["campaign-vulns", id],
      ["campaign-infra", id],
      ["campaign-artifacts", id],
      ["campaign-loot", id],
      ["campaign-access", id],
      ["campaign-commands", id],
    ]) {
      queryClient.invalidateQueries({ queryKey: key });
    }
  };

  const stopMutation = useMutation({
    mutationFn: () => campaignsApi.stop(id),
    onSuccess: () => {
      setConfirm(null);
      invalidateCampaign();
      pushNote({
        kind: "success",
        title: "Campaign stopped",
        message: "The worker was signalled to terminate. Findings collected so far are kept.",
      });
    },
    onError: (e) => {
      setConfirm(null);
      pushNote({
        kind: "error",
        title: "Stop failed",
        message: e instanceof Error ? e.message : "Could not stop the campaign.",
      });
    },
  });

  const resumeMutation = useMutation({
    mutationFn: () => campaignsApi.resume(id),
    onSuccess: (res) => {
      invalidateCampaign();
      pushNote({
        kind: "success",
        title: "Campaign resumed",
        message: res.message || "The worker was relaunched; live output will resume shortly.",
      });
    },
    onError: (e) => {
      pushNote({
        kind: "error",
        title: "Resume failed",
        message: e instanceof Error ? e.message : "Could not resume the campaign.",
      });
    },
  });

  const deleteMutation = useMutation({
    mutationFn: () => campaignsApi.remove(id),
    onSuccess: () => {
      setConfirm(null);
      queryClient.invalidateQueries({ queryKey: ["campaigns"] });
      pushNote({
        kind: "success",
        title: "Campaign deleted",
        message: "The campaign and its data were removed. Any generated report is kept on the Reports page.",
      });
      navigate("/campaigns");
    },
    onError: (e) => {
      setConfirm(null);
      pushNote({
        kind: "error",
        title: "Delete failed",
        message: e instanceof Error ? e.message : "Could not delete the campaign.",
      });
    },
  });

  // Pull a file an agent extracted inside the toolbox container into the served
  // artifact store, so its bytes render in the Evidence tab (view / download).
  const retrieveMutation = useMutation({
    mutationFn: (v: { path: string; findingId?: string }) =>
      campaignsApi.retrieveArtifact(id, v.path, v.findingId),
    onSuccess: (res) => {
      queryClient.invalidateQueries({ queryKey: ["campaign-artifacts", id] });
      queryClient.invalidateQueries({ queryKey: ["campaign-loot", id] });
      pushNote({
        kind: "success",
        title: res.status === "fetched" ? "File fetched from target" : "File retrieved",
        message: `${res.filename} (${res.bytes.toLocaleString()} bytes) added to evidence.`,
      });
    },
    onError: (e) => {
      pushNote({
        kind: "error",
        title: "Retrieve failed",
        message: e instanceof Error ? e.message : "Could not read file from container.",
      });
    },
  });

  const vulnsQuery = useQuery({
    queryKey: ["campaign-vulns", id],
    queryFn: () => campaignsApi.vulnerabilities(id, { limit: 500 }),
    refetchInterval: isLive ? 5_000 : false,
    enabled: !!id,
  });

  const infraQuery = useQuery({
    queryKey: ["campaign-infra", id],
    queryFn: () => campaignsApi.infrastructure(id),
    refetchInterval: isLive ? 5_000 : false,
    enabled: !!id,
  });

  const artifactsQuery = useQuery({
    queryKey: ["campaign-artifacts", id],
    queryFn: () => campaignsApi.artifacts(id),
    refetchInterval: isLive ? 10_000 : false,
    enabled: !!id,
  });

  const lootQuery = useQuery({
    queryKey: ["campaign-loot", id],
    queryFn: () => campaignsApi.loot(id),
    refetchInterval: isLive ? 15_000 : false,
    enabled: !!id,
  });

  const accessQuery = useQuery({
    queryKey: ["campaign-access", id],
    queryFn: () => campaignsApi.access(id),
    refetchInterval: isLive ? 12_000 : false,
    enabled: !!id,
  });

  const commandsQuery = useQuery({
    queryKey: ["campaign-commands", id],
    queryFn: () => campaignsApi.commands(id),
    refetchInterval: isLive ? 15_000 : false,
    enabled: !!id,
  });

  // ADB device discovery (live campaigns only) — decides whether the Device
  // Mirror tab is offered. Shares the ["mobile-devices"] cache key with the
  // mirror panel so there is a single poll.
  const devicesQuery = useQuery({
    queryKey: ["mobile-devices"],
    queryFn: () => mobileApi.devices(),
    refetchInterval: isLive ? 6_000 : false,
    enabled: isLive,
    retry: false,
  });
  const connectedDevices = (devicesQuery.data ?? []).filter(
    (d) => d.state === "device" && !d.error,
  ).length;
  const showMobileTab = connectedDevices > 0;

  // Reset to the findings tab when navigating between campaigns.
  useEffect(() => setTab("findings"), [id]);

  // Fall back off the mobile tab if the last device disconnects.
  useEffect(() => {
    if (!showMobileTab) setTab((t) => (t === "mobile" ? "findings" : t));
  }, [showMobileTab]);

  if (campaignQuery.isLoading) return <LoadingState label="LOADING CAMPAIGN" />;
  if (campaignQuery.isError) return <ErrorState />;

  const c = campaignQuery.data!;
  const findings = vulnsQuery.data?.items ?? [];
  const infra = infraQuery.data ?? [];
  const artifacts = artifactsQuery.data ?? [];
  const loot = lootQuery.data?.categories ?? [];
  const access = accessQuery.data ?? [];
  const commands = commandsQuery.data ?? [];
  // Inline extracted-data / exfiltration proof recorded on findings (shown in
  // the Evidence tab alongside served file artifacts).
  const extracted = findings
    .filter((f) => (f.evidence_extracted_data ?? "").trim())
    .map((f) => ({
      finding_id: f.id,
      finding_title: f.title,
      severity: f.severity,
      status: f.status,
      category: f.category,
      data: (f.evidence_extracted_data ?? "").trim(),
    }));

  return (
    <div>
      <BackLink to="/campaigns" label="Campaigns" />

      <PageHeader
        title={c.target_host || c.target_ip || c.id}
        subtitle={c.methodology}
        actions={
          <>
            <LiveBadge
              status={c.status}
              startIso={c.created_at}
              durationSeconds={c.duration_seconds}
            />
            {c.report_path && (
              <Link to={`/campaigns/${c.id}/report`}>
                <Button variant="secondary" size="sm">
                  <FileText className="h-4 w-4" />
                  Report
                </Button>
              </Link>
            )}
            {isLive ? (
              <Button
                variant="danger"
                size="sm"
                onClick={() => setConfirm("stop")}
                disabled={stopMutation.isPending}
              >
                <Square className="h-4 w-4" />
                Stop
              </Button>
            ) : (
              <>
                <Button
                  variant="primary"
                  size="sm"
                  onClick={() => resumeMutation.mutate()}
                  disabled={resumeMutation.isPending}
                >
                  <Play className="h-4 w-4" />
                  {resumeMutation.isPending ? "Resuming…" : "Continue"}
                </Button>
                <Button
                  variant="danger"
                  size="sm"
                  onClick={() => setConfirm("delete")}
                  disabled={deleteMutation.isPending}
                >
                  <Trash2 className="h-4 w-4" />
                  Delete
                </Button>
              </>
            )}
          </>
        }
      />

      <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
        <Stat label="Open Findings" value={c.open_vulns} accent="var(--amber)" />
        <Stat label="Critical" value={c.stats.critical} accent="var(--sev-critical)" />
        <Stat label="Exploited" value={c.stats.exploited} accent="var(--red)" />
        <Stat
          label="Duration"
          value={isLive ? "LIVE" : formatDuration(c.duration_seconds)}
          accent="var(--cyan)"
        />
      </div>

      {/* Live split-panel: terminal stream + live findings feed */}
      {isLive && (
        <div className="mt-6 grid grid-cols-1 gap-6 xl:grid-cols-12">
          <div className="h-[460px] xl:col-span-8">
            <Suspense
              fallback={
                <div className="flex h-full items-center justify-center rounded-hud border border-border bg-term-bg">
                  <LoadingState label="LOADING TERMINAL" />
                </div>
              }
            >
              <TerminalPanel
                streamKey={c.id}
                active={isLive}
                connect={(h) => subscribeTerminal(c.id, h)}
                endedMessage="── campaign ended — terminal stream closed ──"
              />
            </Suspense>
          </div>
          <div className="h-[460px] overflow-hidden rounded-hud border border-border bg-surface xl:col-span-4">
            <LiveFindingsFeed
              campaignId={c.id}
              seed={findings}
              live={isLive}
              onSelect={setSelected}
            />
          </div>
        </div>
      )}

      {/* Metadata + severity breakdown */}
      <div className="mt-6 grid grid-cols-1 gap-6 xl:grid-cols-3">
        <Panel label="CAMPAIGN METADATA">
          <dl className="space-y-2 p-4 text-sm">
            <InfoRow label="Campaign ID" value={c.id} mono />
            <InfoRow label="Session ID" value={c.session_id || "—"} mono />
            <InfoRow label="Target Host" value={c.target_host || "—"} mono />
            <InfoRow label="Target IP" value={c.target_ip || "—"} mono />
            <InfoRow label="Engagement Mode" value={(c.engagement_mode || "pentest").toUpperCase()} />
            {c.roe?.exploitation_ceiling && (
              <InfoRow label="Exploitation Ceiling" value={c.roe.exploitation_ceiling} mono />
            )}
            <InfoRow label="Overall Risk" value={c.overall_risk} />
            <InfoRow label="Total Findings" value={String(c.stats.total_findings)} />
            <InfoRow label="Confirmed" value={String(c.stats.confirmed)} />
            {c.stats.post_exploited > 0 && (
              <InfoRow label="Post-Exploited" value={String(c.stats.post_exploited)} />
            )}
            <InfoRow label="Suspected" value={String(c.stats.suspected)} />
            <InfoRow label="Started" value={formatDate(c.created_at)} />
            <InfoRow label="Report" value={c.report_path ? "Available" : "—"} />
          </dl>
        </Panel>

        <Panel label="SEVERITY BREAKDOWN" className="xl:col-span-2">
          <SeverityDonut counts={c.stats} />
        </Panel>
      </div>

      {/* Findings / Infrastructure tabs */}
      <div className="mt-6">
        <Tabs
          tabs={[
            { value: "findings", label: "Findings", hint: String(findings.length) },
            {
              value: "infrastructure",
              label: "Infrastructure",
              hint: String(infra.length),
            },
            { value: "evidence", label: "Evidence", hint: String(artifacts.length + extracted.length) },
            ...(showMobileTab
              ? [{
                  value: "mobile",
                  label: "Device Mirror",
                  hint: String(connectedDevices),
                }]
              : []),
          ]}
          value={tab}
          onChange={(v) => setTab(v as TabKey)}
          action={
            isLive ? (
              <span className="flex items-center gap-1.5 font-mono text-[0.625rem] uppercase tracking-widest text-green">
                <span className="live-dot animate-pulse-live" /> Live
              </span>
            ) : undefined
          }
        />

        <div
          role="tabpanel"
          aria-label="Findings"
          className="mt-4 rounded-hud border border-border bg-surface"
          hidden={tab !== "findings"}
        >
          <FindingsTable
            items={findings}
            isLoading={vulnsQuery.isLoading}
            isError={vulnsQuery.isError}
            onSelect={setSelected}
          />
        </div>

        <div
          role="tabpanel"
          aria-label="Infrastructure"
          className="mt-4"
          hidden={tab !== "infrastructure"}
        >
          <Panel flat>
            {infraQuery.isLoading ? (
              <LoadingState label="MAPPING INFRASTRUCTURE" />
            ) : infraQuery.isError ? (
              <ErrorState />
            ) : (
              <Suspense fallback={<LoadingState label="LOADING GRAPH" />}>
                <InfraGraph
                  nodes={infra}
                  findings={findings}
                  animated={isLive}
                  onSelectFinding={setSelected}
                />
              </Suspense>
            )}
          </Panel>
        </div>

        <div
          role="tabpanel"
          aria-label="Evidence"
          className="mt-4 rounded-hud border border-border bg-surface"
          hidden={tab !== "evidence"}
        >
          {artifactsQuery.isLoading ? (
            <LoadingState label="LOADING EVIDENCE" />
          ) : artifactsQuery.isError ? (
            <ErrorState />
          ) : (
            <EvidenceGallery
              artifacts={artifacts}
              extracted={extracted}
              loot={loot}
              access={access}
              commands={commands}
              onOpenFinding={(fid) => {
                const f = findings.find((x) => x.id === fid);
                if (f) setSelected(f);
              }}
              onRetrieveFile={(path, findingId) =>
                retrieveMutation.mutate({ path, findingId })
              }
              retrievingPath={
                retrieveMutation.isPending
                  ? retrieveMutation.variables?.path ?? null
                  : null
              }
            />
          )}
        </div>

        {showMobileTab && (
          <div
            role="tabpanel"
            aria-label="Device Mirror"
            className="mt-4"
            hidden={tab !== "mobile"}
          >
            {tab === "mobile" && (
              <Suspense fallback={<LoadingState label="LOADING DEVICE MIRROR" />}>
                <MobileDeviceMirror title="Live Device Mirror" />
              </Suspense>
            )}
          </div>
        )}
      </div>

      {c.executive_summary && (
        <Panel label="EXECUTIVE SUMMARY" className="mt-6">
          <div
            className="report-prose p-5"
            dangerouslySetInnerHTML={{
              __html: renderMarkdown(c.executive_summary),
            }}
          />
        </Panel>
      )}

      <FindingDrawer finding={selected} onClose={() => setSelected(null)} />

      <ConfirmDialog
        open={confirm === "stop"}
        title="Stop this campaign?"
        message="The running pentest worker will be terminated and the campaign marked as aborted. Findings collected so far are kept."
        confirmLabel="Stop campaign"
        busy={stopMutation.isPending}
        onConfirm={() => stopMutation.mutate()}
        onCancel={() => setConfirm(null)}
      />

      <ConfirmDialog
        open={confirm === "delete"}
        title="Delete this campaign?"
        message={
          <>
            This permanently removes the campaign and its findings &amp;
            infrastructure data. The generated report (if any) is preserved on
            the Reports page. This cannot be undone.
          </>
        }
        confirmLabel="Delete campaign"
        busy={deleteMutation.isPending}
        onConfirm={() => deleteMutation.mutate()}
        onCancel={() => setConfirm(null)}
      />
    </div>
  );
}
