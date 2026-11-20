import { useQuery } from "@tanstack/react-query";
import { Cpu, Layers, Sparkles, Star } from "lucide-react";
import { modelRoutingApi } from "@/api/system";
import { Panel } from "@/components/ui/Panel";
import { LoadingState, EmptyState } from "@/components/ui/States";
import { cn } from "@/lib/cn";
import type { ModelRoutingEntry } from "@/types";

/** Trim the provider prefix / free suffix for a compact display name. */
const shortModel = (m: string) =>
  m.replace(/^opencode\//, "").replace(/-free$/, "");

/** 'global' first, then alphabetical. */
function scopeOrder(a: string, b: string): number {
  if (a === b) return 0;
  if (a === "global") return -1;
  if (b === "global") return 1;
  return a.localeCompare(b);
}

/**
 * Adaptive model routing — surfaces which free model has performed best on each
 * tech stack (learned from finalized campaigns). The starred model is the one a
 * new launch on that scope is automatically routed to.
 */
export function ModelRoutingPanel() {
  const { data, isLoading, isError } = useQuery({
    queryKey: ["model-routing"],
    queryFn: modelRoutingApi.get,
    refetchInterval: 30_000,
  });

  const scopes = data?.scopes ?? {};
  const scopeNames = Object.keys(scopes).sort(scopeOrder);
  const modelCount = new Set(
    scopeNames.flatMap((s) => scopes[s].map((e) => e.model)),
  ).size;

  const empty = !isLoading && (isError || scopeNames.length === 0);

  return (
    <Panel
      label="ADAPTIVE MODEL ROUTING"
      action={
        !empty && !isLoading ? (
          <span className="hud-label text-text-muted">
            {scopeNames.length} scopes · {modelCount} models · routed by eff-score
          </span>
        ) : undefined
      }
    >
      {isLoading ? (
        <div className="p-6">
          <LoadingState label="LOADING ROUTING" />
        </div>
      ) : empty ? (
        <EmptyState
          icon={<Sparkles className="h-8 w-8" />}
          title="NO ROUTING DATA YET"
          message="Batitong learns which free model performs best per tech stack as campaigns finalize. Run a few assessments — the strongest model per scope is then chosen automatically for the next launch."
        />
      ) : (
        <div className="grid grid-cols-1 gap-3 p-3 md:grid-cols-2 xl:grid-cols-3">
          {scopeNames.map((scope) => (
            <ScopeCard
              key={scope}
              scope={scope}
              entries={scopes[scope]}
            />
          ))}
        </div>
      )}
    </Panel>
  );
}

/** The routing metric: effective score (quality x reliability x recency x
 * confidence) when the backend provides it, else the raw average. */
const routingScore = (e: ModelRoutingEntry) => e.eff_score ?? e.score;

function ScopeCard({
  scope,
  entries,
}: {
  scope: string;
  entries: ModelRoutingEntry[];
}) {
  const maxScore = Math.max(...entries.map(routingScore), 0.1);
  const isGlobal = scope === "global";

  return (
    <div className="rounded-hud border border-border bg-surface-alt">
      <header className="flex items-center gap-2 border-b border-border px-3 py-2">
        {isGlobal ? (
          <Cpu className="h-3.5 w-3.5 shrink-0 text-cyan" />
        ) : (
          <Layers className="h-3.5 w-3.5 shrink-0 text-green" />
        )}
        <span className="hud-label truncate">{scope}</span>
      </header>
      <ul className="divide-y divide-border/60">
        {entries.map((e) => {
          const routed = e.routed === true;
          return (
            <li key={e.model} className="px-3 py-2">
              <div className="flex items-center justify-between gap-2">
                <div className="flex min-w-0 items-center gap-1.5">
                  {routed && (
                    <Star
                      className="h-3 w-3 shrink-0 text-amber"
                      fill="currentColor"
                    />
                  )}
                  <span
                    className={cn(
                      "truncate font-mono text-xs",
                      routed ? "text-text-primary" : "text-text-sec",
                    )}
                    title={e.model}
                  >
                    {shortModel(e.model)}
                  </span>
                  {routed && (
                    <span className="shrink-0 text-[10px] uppercase tracking-wide text-amber">
                      routed
                    </span>
                  )}
                </div>
                <span
                  className="shrink-0 font-mono text-xs text-text-muted"
                  title={`eff ${routingScore(e).toFixed(2)} · raw avg ${e.score.toFixed(2)}`}
                >
                  {routingScore(e).toFixed(1)}
                </span>
              </div>
              <div className="mt-1 flex items-center gap-2">
                <div className="h-1 flex-1 overflow-hidden rounded bg-border">
                  <div
                    className="h-full rounded"
                    style={{
                      width: `${Math.max(4, (routingScore(e) / maxScore) * 100)}%`,
                      background: routed ? "var(--amber)" : "var(--cyan)",
                    }}
                  />
                </div>
                <span className="shrink-0 font-mono text-[10px] text-text-muted">
                  {e.runs}r
                  {e.reliability != null && e.reliability < 1
                    ? ` · ${Math.round(e.reliability * 100)}% ok`
                    : ""}
                  {e.failures ? ` · ${e.failures}✗` : ""}
                  {" · "}
                  {e.confirmed_plus}✓
                  {e.exploited_plus > 0 ? ` · ${e.exploited_plus}⚡` : ""}
                </span>
              </div>
            </li>
          );
        })}
      </ul>
    </div>
  );
}
