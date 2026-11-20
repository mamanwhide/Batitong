import { useMemo, useState } from "react";
import { ChevronDown, ChevronRight } from "lucide-react";
import type { Severity, Vulnerability } from "@/types";
import { SeverityBadge } from "@/components/ui/SeverityBadge";
import {
  SEVERITY_COLOR, SEVERITY_LABEL, SEVERITY_ORDER, normalizeSeverity,
} from "@/lib/severity";
import { findingStatusMeta } from "@/lib/status";
import { LoadingState, ErrorState, EmptyState } from "@/components/ui/States";

export type GroupBy = "severity" | "category" | "host" | "agent";

interface FindingsGroupedProps {
  items: Vulnerability[];
  groupBy: GroupBy;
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

function keyOf(v: Vulnerability, by: GroupBy): string {
  switch (by) {
    case "severity":
      return v.severity ?? "info";
    case "category":
      return (v.category ?? "uncategorized").toLowerCase();
    case "host":
      return hostOf(v.endpoint) || "unknown";
    case "agent":
      return (v.discovered_by_agent ?? "unknown").toLowerCase();
  }
}

function labelOf(key: string, by: GroupBy): string {
  if (by === "severity") return SEVERITY_LABEL[normalizeSeverity(key)];
  return key.replace(/[_-]+/g, " ").replace(/\b\w/g, (c) => c.toUpperCase());
}

export function FindingsGrouped({
  items, groupBy, isLoading, isError, onSelect,
}: FindingsGroupedProps) {
  const groups = useMemo(() => {
    const map = new Map<string, Vulnerability[]>();
    for (const v of items) {
      const k = keyOf(v, groupBy);
      (map.get(k) ?? map.set(k, []).get(k)!).push(v);
    }
    const entries = [...map.entries()];
    if (groupBy === "severity") {
      entries.sort(
        (a, b) =>
          SEVERITY_ORDER.indexOf(normalizeSeverity(a[0])) -
          SEVERITY_ORDER.indexOf(normalizeSeverity(b[0])),
      );
    } else {
      entries.sort((a, b) => b[1].length - a[1].length);
    }
    return entries;
  }, [items, groupBy]);

  const [collapsed, setCollapsed] = useState<Set<string>>(new Set());
  const toggle = (k: string) =>
    setCollapsed((prev) => {
      const next = new Set(prev);
      if (next.has(k)) next.delete(k);
      else next.add(k);
      return next;
    });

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
    <div className="flex flex-col gap-2">
      {groups.map(([key, rows]) => {
        const open = !collapsed.has(key);
        return (
          <div key={key} className="rounded-hud border border-border bg-surface">
            <button
              type="button"
              onClick={() => toggle(key)}
              className="flex w-full items-center gap-2 px-3 py-2 text-left transition-colors hover:bg-surface-alt"
            >
              {open ? (
                <ChevronDown className="h-3.5 w-3.5 text-text-muted" />
              ) : (
                <ChevronRight className="h-3.5 w-3.5 text-text-muted" />
              )}
              <span className="font-mono text-xs uppercase tracking-wide text-text-primary">
                {labelOf(key, groupBy)}
              </span>
              <span className="font-mono text-[0.625rem] text-text-muted">
                {rows.length}
              </span>
              <span className="ml-auto w-32 shrink-0">
                <MiniBar rows={rows} />
              </span>
            </button>
            {open && (
              <ul className="divide-y divide-border/40 border-t border-border">
                {rows.map((v) => (
                  <li key={v.id}>
                    <button
                      type="button"
                      onClick={() => onSelect(v)}
                      title={v.title}
                      className="flex w-full items-center gap-2 px-3 py-1.5 text-left transition-colors hover:bg-surface-alt"
                    >
                      <SeverityBadge severity={normalizeSeverity(v.severity)} />
                      <span className="min-w-0 flex-1 truncate text-xs text-text-primary">
                        {v.title}
                      </span>
                      <span
                        className="shrink-0 font-mono text-[0.625rem] uppercase tracking-widest"
                        style={{ color: findingStatusMeta(v.status).color }}
                      >
                        {findingStatusMeta(v.status).label}
                      </span>
                    </button>
                  </li>
                ))}
              </ul>
            )}
          </div>
        );
      })}
    </div>
  );
}

/** Severity distribution of a group as a compact stacked bar. */
function MiniBar({ rows }: { rows: Vulnerability[] }) {
  const counts: Record<Severity, number> = {
    critical: 0, high: 0, medium: 0, low: 0, info: 0,
  };
  for (const v of rows) counts[normalizeSeverity(v.severity)] += 1;
  const total = rows.length || 1;
  return (
    <span className="flex h-1.5 w-full overflow-hidden rounded-sm bg-term-bg">
      {SEVERITY_ORDER.map((s) => {
        const n = counts[s];
        if (!n) return null;
        return (
          <span
            key={s}
            title={`${SEVERITY_LABEL[s]} — ${n}`}
            style={{ width: `${(n / total) * 100}%`, backgroundColor: SEVERITY_COLOR[s] }}
          />
        );
      })}
    </span>
  );
}
