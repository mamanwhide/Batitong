import { useMemo } from "react";
import type { FindingStatus, Vulnerability } from "@/types";
import { findingStatusMeta } from "@/lib/status";
import { SeverityBadge } from "@/components/ui/SeverityBadge";
import { normalizeSeverity } from "@/lib/severity";
import { LoadingState, ErrorState, EmptyState } from "@/components/ui/States";

/**
 * Findings as a status pipeline (kanban). Columns are the exploitation-depth
 * stages; cards flow left→right as findings are proven and driven deeper. A
 * compact, modern alternative to the flat table. Read-only; click opens the
 * finding drawer.
 */
const BOARD_COLUMNS: FindingStatus[] = [
  "suspected", "confirmed", "exploited", "post_exploited", "cleaned_up",
];

interface FindingsBoardProps {
  items: Vulnerability[];
  isLoading?: boolean;
  isError?: boolean;
  onSelect: (v: Vulnerability) => void;
}

function hostOf(endpoint?: string): string {
  const e = (endpoint ?? "").trim();
  if (!e) return "";
  try {
    return new URL(e).hostname;
  } catch {
    return e.replace(/^[a-z]+:\/\//i, "").split(/[/?#]/)[0].split(":")[0] || "";
  }
}

export function FindingsBoard({
  items, isLoading, isError, onSelect,
}: FindingsBoardProps) {
  const cols = useMemo(() => {
    const map: Record<string, Vulnerability[]> = {};
    for (const c of BOARD_COLUMNS) map[c] = [];
    for (const v of items) {
      let st = String(v.status ?? "suspected");
      if (st === "unconfirmed") st = "suspected";
      (map[st] ?? (map[st] = [])).push(v);
    }
    return map;
  }, [items]);

  if (isLoading) return <LoadingState label="LOADING FINDINGS" />;
  if (isError) return <ErrorState />;
  if (!items.length) {
    return (
      <EmptyState
        title="NO FINDINGS"
        message="Nothing matches the current filters."
      />
    );
  }

  return (
    <div className="grid grid-cols-1 gap-3 md:grid-cols-3 xl:grid-cols-5">
      {BOARD_COLUMNS.map((st) => {
        const meta = findingStatusMeta(st);
        const list = cols[st] ?? [];
        return (
          <div
            key={st}
            className="flex min-w-0 flex-col rounded-hud border border-border bg-surface"
            style={{ borderTop: `2px solid ${meta.color}` }}
          >
            <div className="flex items-center gap-2 border-b border-border px-3 py-2">
              <span className="hud-label flex-1" style={{ color: meta.color }}>
                {meta.label}
              </span>
              <span className="font-mono text-[0.625rem] text-text-muted">
                {list.length}
              </span>
            </div>
            <div className="flex max-h-[68vh] flex-col gap-2 overflow-auto p-2">
              {list.length === 0 ? (
                <p className="px-1 py-2 font-mono text-[0.7rem] text-text-muted">
                  —
                </p>
              ) : (
                list.map((v) => (
                  <button
                    key={v.id}
                    type="button"
                    onClick={() => onSelect(v)}
                    title={v.title}
                    className="flex flex-col gap-1 rounded-lg border border-border/60 bg-term-bg px-2 py-2 text-left transition-colors hover:border-cyan"
                  >
                    <div className="flex items-center gap-1.5">
                      <SeverityBadge severity={normalizeSeverity(v.severity)} />
                      {typeof v.cvss_score === "number" && v.cvss_score > 0 && (
                        <span className="font-mono text-[0.625rem] text-text-muted">
                          CVSS {v.cvss_score.toFixed(1)}
                        </span>
                      )}
                    </div>
                    <span className="truncate text-xs text-text-primary">
                      {v.title}
                    </span>
                    <span className="truncate font-mono text-[0.625rem] text-text-muted">
                      {hostOf(v.endpoint) || v.category || v.discovered_by_agent || ""}
                    </span>
                  </button>
                ))
              )}
            </div>
          </div>
        );
      })}
    </div>
  );
}
