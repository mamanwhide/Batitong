import type { Vulnerability } from "@/types";
import { SeverityBadge } from "@/components/ui/SeverityBadge";
import { StatusBadge } from "@/components/ui/StatusBadge";
import { EmptyState, LoadingState, ErrorState } from "@/components/ui/States";
import { normalizeSeverity } from "@/lib/severity";
import { formatRelative, truncate } from "@/lib/format";
import { ShieldAlert } from "lucide-react";

interface FindingsTableProps {
  items: Vulnerability[];
  isLoading?: boolean;
  isError?: boolean;
  onSelect: (finding: Vulnerability) => void;
  /** Show the per-row target/campaign column (global findings view). */
  showAgent?: boolean;
}

const COLS = ["Severity", "Title", "Endpoint", "Status", "Agent", "Found"];

/**
 * Dense findings table. Rows are keyboard-focusable and open the detail drawer.
 * Severity is shown by badge + left border (color + label, never color alone).
 */
export function FindingsTable({
  items,
  isLoading,
  isError,
  onSelect,
}: FindingsTableProps) {
  if (isLoading) return <LoadingState label="LOADING FINDINGS" />;
  if (isError) return <ErrorState />;
  if (items.length === 0) {
    return (
      <EmptyState
        icon={<ShieldAlert className="h-8 w-8" />}
        title="NO FINDINGS"
        message="No vulnerabilities match the current filter."
      />
    );
  }

  return (
    <div className="overflow-x-auto">
      <table className="w-full text-sm">
        <thead>
          <tr className="border-b border-border text-left">
            {COLS.map((c) => (
              <th key={c} className="hud-label px-4 py-2.5 font-normal">
                {c}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {items.map((v) => {
            const sev = normalizeSeverity(v.severity);
            return (
              <tr
                key={v.id}
                tabIndex={0}
                role="button"
                onClick={() => onSelect(v)}
                onKeyDown={(e) => {
                  if (e.key === "Enter" || e.key === " ") {
                    e.preventDefault();
                    onSelect(v);
                  }
                }}
                className="cursor-pointer border-b border-border/50 transition-colors hover:bg-surface-alt focus-visible:bg-surface-alt"
                style={{ boxShadow: `inset 3px 0 0 var(--sev-${sev})` }}
              >
                <td className="px-4 py-3">
                  <SeverityBadge severity={sev} />
                </td>
                <td className="px-4 py-3">
                  <span className="font-display uppercase tracking-wide text-text-primary">
                    {truncate(v.title, 56)}
                  </span>
                </td>
                <td className="px-4 py-3 font-mono text-xs text-text-sec">
                  {truncate(v.endpoint ?? "—", 32)}
                </td>
                <td className="px-4 py-3">
                  <StatusBadge status={v.status} kind="finding" />
                </td>
                <td className="px-4 py-3 font-mono text-xs text-text-muted">
                  {v.discovered_by_agent || "—"}
                </td>
                <td className="px-4 py-3 font-mono text-xs text-text-muted">
                  {formatRelative(v.discovered_at)}
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

interface PaginationProps {
  total: number;
  limit: number;
  offset: number;
  onChange: (offset: number) => void;
}

/** Simple offset pager. */
export function Pagination({ total, limit, offset, onChange }: PaginationProps) {
  const page = Math.floor(offset / limit) + 1;
  const pages = Math.max(1, Math.ceil(total / limit));
  if (total <= limit) return null;

  return (
    <div className="flex items-center justify-between border-t border-border px-4 py-2.5">
      <span className="font-mono text-xs text-text-muted">
        {offset + 1}–{Math.min(offset + limit, total)} of {total}
      </span>
      <div className="flex items-center gap-2">
        <button
          type="button"
          disabled={page <= 1}
          onClick={() => onChange(Math.max(0, offset - limit))}
          className="rounded-md border border-border px-2.5 py-1 font-mono text-[0.625rem] uppercase tracking-widest text-text-sec transition-colors hover:border-text-muted hover:text-text-primary disabled:opacity-30"
        >
          Prev
        </button>
        <span className="font-mono text-xs text-text-sec">
          {page}/{pages}
        </span>
        <button
          type="button"
          disabled={page >= pages}
          onClick={() => onChange(offset + limit)}
          className="rounded-md border border-border px-2.5 py-1 font-mono text-[0.625rem] uppercase tracking-widest text-text-sec transition-colors hover:border-text-muted hover:text-text-primary disabled:opacity-30"
        >
          Next
        </button>
      </div>
    </div>
  );
}
