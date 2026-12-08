import { Badge } from "@/components/ui/Badge";
import { Panel } from "@/components/ui/Panel";
import { ErrorState, LoadingState } from "@/components/ui/States";
import { formatDate } from "@/lib/format";
import type {
  BlackboardFact,
  BlackboardIntent,
  BlackboardSnapshot,
} from "@/api/campaigns";

interface BlackboardPanelProps {
  snapshot?: BlackboardSnapshot;
  loading?: boolean;
  error?: boolean;
}

const PRIORITY_COLOR = ["var(--red)", "var(--amber)", "var(--cyan)", "var(--text-muted)", "var(--text-muted)"];

function priorityColor(priority: number): string {
  return PRIORITY_COLOR[Math.min(5, Math.max(1, priority)) - 1] ?? "var(--text-muted)";
}

function intentStatusColor(status: string): string {
  if (status === "claimed" || status === "running") return "var(--amber)";
  if (status === "done") return "var(--green)";
  if (status === "blocked" || status === "abandoned") return "var(--red)";
  return "var(--cyan)";
}

function factSummary(fact: BlackboardFact): string {
  const value = fact.value || {};
  const candidate =
    value.title ?? value.label ?? value.host ?? value.obtained_from ?? value.note ?? fact.key;
  const text = String(candidate ?? "");
  return text.length > 140 ? `${text.slice(0, 137)}…` : text;
}

function IntentRow({ intent }: { intent: BlackboardIntent }) {
  const lease = intent.lease || { owner: "", generation: 0, expires_at: "" };
  return (
    <div className="border-b border-border px-4 py-3 last:border-b-0">
      <div className="flex flex-wrap items-center gap-2">
        <Badge color={priorityColor(intent.priority)}>P{intent.priority}</Badge>
        <Badge color={intentStatusColor(intent.status)}>{intent.status}</Badge>
        <span className="text-sm font-medium text-text-primary">{intent.title}</span>
        <span className="ml-auto font-mono text-[0.625rem] uppercase tracking-widest text-text-muted">
          {intent.id}
        </span>
      </div>
      <div className="mt-1 flex flex-wrap gap-x-4 gap-y-1 text-xs text-text-muted">
        {intent.plane && <span>plane: {intent.plane}</span>}
        {intent.specialist && <span>specialist: {intent.specialist}</span>}
        {intent.depends_on.length > 0 && (
          <span>depends: {intent.depends_on.join(", ")}</span>
        )}
        {lease.owner && (
          <span>
            lease: {lease.owner} · gen {lease.generation} · until {formatDate(lease.expires_at)}
          </span>
        )}
      </div>
      {intent.objective && (
        <p className="mt-1 text-xs leading-relaxed text-text-sec">{intent.objective}</p>
      )}
      {intent.evidence_gap && (
        <p className="mt-1 text-xs leading-relaxed text-amber">
          gap: {intent.evidence_gap}
        </p>
      )}
      {intent.outcome && (
        <p className="mt-1 text-xs leading-relaxed text-text-muted">outcome: {intent.outcome}</p>
      )}
    </div>
  );
}

export function BlackboardPanel({ snapshot, loading, error }: BlackboardPanelProps) {
  if (loading) return <LoadingState label="LOADING BLACKBOARD" />;
  if (error || !snapshot) {
    return <ErrorState message="The campaign blackboard is not available yet." />;
  }

  const counts = snapshot.counts;
  const open = snapshot.open_intents || [];
  const facts = snapshot.facts || [];
  const hints = snapshot.hints || [];
  const factKinds = Object.entries(counts.facts_by_kind || {}).sort((a, b) => b[1] - a[1]);

  return (
    <div className="space-y-4">
      <div className="grid grid-cols-2 gap-3 md:grid-cols-5">
        <Panel flat className="p-3">
          <p className="hud-label">Open intents</p>
          <p className="mt-1 text-2xl font-semibold text-cyan">{counts.open_intents}</p>
        </Panel>
        <Panel flat className="p-3">
          <p className="hud-label">Claimed</p>
          <p className="mt-1 text-2xl font-semibold text-amber">
            {(counts.intents_by_status?.claimed || 0) + (counts.intents_by_status?.running || 0)}
          </p>
        </Panel>
        <Panel flat className="p-3">
          <p className="hud-label">Facts</p>
          <p className="mt-1 text-2xl font-semibold text-text-primary">{counts.facts}</p>
          <p className="text-[0.625rem] text-text-muted">
            {counts.facts_projected} projected · {counts.facts_explicit} explicit
          </p>
        </Panel>
        <Panel flat className="p-3">
          <p className="hud-label">Hints</p>
          <p className="mt-1 text-2xl font-semibold text-text-primary">{counts.hints}</p>
        </Panel>
        <Panel flat className="p-3">
          <p className="hud-label">Expired leases</p>
          <p className={`mt-1 text-2xl font-semibold ${counts.expired_leases ? "text-red" : "text-green"}`}>
            {counts.expired_leases}
          </p>
        </Panel>
      </div>

      <Panel
        label="DISPATCH GATE"
        action={
          <span className="flex items-center gap-2">
            <Badge color="var(--green)">{snapshot.dispatch_audit?.allowed ?? 0} allowed</Badge>
            <Badge color="var(--red)">{snapshot.dispatch_audit?.denied ?? 0} denied</Badge>
          </span>
        }
      >
        {(snapshot.dispatch_audit?.events?.length ?? 0) === 0 ? (
          <p className="px-4 py-6 text-sm text-text-muted">
            No specialist dispatch recorded yet. The gate validates the intent lease before
            every <span className="font-mono">task</span> call.
          </p>
        ) : (
          <div className="max-h-[240px] overflow-auto">
            {snapshot.dispatch_audit.events
              .slice()
              .reverse()
              .slice(0, 12)
              .map((event, index) => (
                <div
                  key={`${event.ts}-${index}`}
                  className="flex flex-wrap items-center gap-2 border-b border-border px-4 py-2 last:border-b-0"
                >
                  <Badge color={event.decision === "deny" ? "var(--red)" : "var(--green)"}>
                    {event.decision || "event"}
                  </Badge>
                  {event.subagent && (
                    <span className="text-xs text-text-primary">{event.subagent}</span>
                  )}
                  {event.intent && (
                    <span className="font-mono text-[0.625rem] text-text-muted">{event.intent}</span>
                  )}
                  {event.reason && (
                    <span className="text-xs text-text-muted">{event.reason}</span>
                  )}
                  <span className="ml-auto font-mono text-[0.625rem] text-text-muted">
                    {formatDate(event.ts)}
                  </span>
                </div>
              ))}
          </div>
        )}
      </Panel>

      <Panel label="OPEN INTENTS" action={<span className="hud-label">{open.length}</span>}>
        {open.length === 0 ? (
          <p className="px-4 py-6 text-sm text-text-muted">
            No open intents yet. The orchestrator seeds them from dashboard_next_moves or
            proposes them after planning.
          </p>
        ) : (
          open.map((intent) => <IntentRow key={intent.id} intent={intent} />)
        )}
      </Panel>

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
        <Panel label="FACTS" action={<span className="hud-label">{counts.facts}</span>}>
          {facts.length === 0 ? (
            <p className="px-4 py-6 text-sm text-text-muted">No facts recorded yet.</p>
          ) : (
            <div className="max-h-[420px] overflow-auto">
              {factKinds.length > 0 && (
                <div className="flex flex-wrap gap-1.5 border-b border-border px-4 py-2">
                  {factKinds.map(([kind, count]) => (
                    <Badge key={kind}>
                      {kind} {count}
                    </Badge>
                  ))}
                </div>
              )}
              {facts.slice(0, 80).map((fact) => (
                <div key={fact.id} className="border-b border-border px-4 py-2 last:border-b-0">
                  <div className="flex flex-wrap items-center gap-2">
                    <Badge color={fact.confidence === "confirmed" ? "var(--green)" : "var(--amber)"}>
                      {fact.kind}
                    </Badge>
                    <span className="text-xs text-text-primary">{factSummary(fact)}</span>
                    <span className="ml-auto font-mono text-[0.625rem] text-text-muted">
                      {fact.projected ? "projected" : fact.source}
                    </span>
                  </div>
                  <p className="mt-0.5 font-mono text-[0.625rem] text-text-muted">{fact.key}</p>
                </div>
              ))}
            </div>
          )}
        </Panel>

        <Panel label="HINTS" action={<span className="hud-label">{hints.length}</span>}>
          {hints.length === 0 ? (
            <p className="px-4 py-6 text-sm text-text-muted">No operator/planner hints yet.</p>
          ) : (
            <div className="max-h-[420px] overflow-auto">
              {hints.map((hint) => (
                <div key={hint.id} className="border-b border-border px-4 py-3 last:border-b-0">
                  <p className="text-sm text-text-sec">{hint.text}</p>
                  <p className="mt-1 font-mono text-[0.625rem] uppercase tracking-widest text-text-muted">
                    {hint.source} · {formatDate(hint.created_at)}
                  </p>
                </div>
              ))}
            </div>
          )}
        </Panel>
      </div>

      <p className="px-1 text-[0.625rem] leading-relaxed text-text-muted">
        Read-only view. Agents write facts/intents/hints through the MCP blackboard tools;
        evidence still goes through the E1 finding gate. A lease owner + generation fences
        completion, so a replaced worker cannot close someone else&apos;s intent.
      </p>
    </div>
  );
}
