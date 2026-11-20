import { useMemo, useState } from "react";
import { useQuery, keepPreviousData } from "@tanstack/react-query";
import { Download, LayoutGrid, Table2 } from "lucide-react";
import { findingsApi } from "@/api/findings";
import { PageHeader } from "@/components/layout/PageHeader";
import { Panel } from "@/components/ui/Panel";
import { Button } from "@/components/ui/Button";
import { FilterBar, FilterGroup } from "@/components/findings/FilterBar";
import { FindingsTable, Pagination } from "@/components/findings/FindingsTable";
import { FindingDrawer } from "@/components/findings/FindingDrawer";
import { FindingsAnalytics } from "@/components/findings/FindingsAnalytics";
import { FindingsBoard } from "@/components/findings/FindingsBoard";
import { FindingsGrouped, type GroupBy } from "@/components/findings/FindingsGrouped";
import { SEVERITY_COLOR, SEVERITY_LABEL, SEVERITY_ORDER } from "@/lib/severity";
import { FINDING_STATUSES, findingStatusMeta } from "@/lib/status";
import { findingsToCsv, downloadCsv } from "@/lib/csv";
import { useNotifications } from "@/store/notifications";
import type { FindingStatus, Severity, Vulnerability } from "@/types";

const PAGE_SIZE = 25;

export function FindingsPage() {
  const [severities, setSeverities] = useState<Set<Severity>>(new Set());
  const [statuses, setStatuses] = useState<Set<FindingStatus>>(new Set());
  const [category, setCategory] = useState<string | null>(null);
  const [agent, setAgent] = useState<string | null>(null);
  const [offset, setOffset] = useState(0);
  const [selected, setSelected] = useState<Vulnerability | null>(null);
  const [view, setView] = useState<"table" | "board">("table");
  const [groupBy, setGroupBy] = useState<GroupBy | "none">("none");

  const filter = useMemo(
    () => ({
      severity: severities.size ? Array.from(severities).join(",") : undefined,
      status: statuses.size ? Array.from(statuses).join(",") : undefined,
      category: category ?? undefined,
      agent: agent ?? undefined,
      limit: PAGE_SIZE,
      offset,
    }),
    [severities, statuses, category, agent, offset],
  );

  const { data, isLoading, isError, isFetching } = useQuery({
    queryKey: ["findings", filter],
    queryFn: () => findingsApi.list(filter),
    placeholderData: keepPreviousData,
    refetchInterval: 15_000,
  });

  const items = data?.items ?? [];
  const total = data?.total ?? 0;
  const hasActive =
    severities.size > 0 || statuses.size > 0 || !!category || !!agent;

  // Server-side aggregate for the analytics band (stable overview, not page-capped).
  const summaryQuery = useQuery({
    queryKey: ["findings-summary"],
    queryFn: () => findingsApi.summary(),
    refetchInterval: 30_000,
    staleTime: 20_000,
  });
  const summary = summaryQuery.data;

  // Bulk set for the board / grouped views (fetched only when one is active).
  const bulkEnabled = view === "board" || groupBy !== "none";
  const bulkQuery = useQuery({
    queryKey: [
      "findings-bulk", filter.severity, filter.status, filter.category, filter.agent,
    ],
    queryFn: () =>
      findingsApi.list({
        severity: filter.severity,
        status: filter.status,
        category: filter.category,
        agent: filter.agent,
        limit: 500,
        offset: 0,
      }),
    enabled: bulkEnabled,
    refetchInterval: bulkEnabled ? 15_000 : false,
  });
  const bulkItems = bulkQuery.data?.items ?? [];
  const [exporting, setExporting] = useState(false);
  const pushNote = useNotifications((s) => s.push);

  async function exportCsv() {
    if (exporting || total === 0) return;
    setExporting(true);
    try {
      // Export the full ACTIVE-filter set (all four facets — earlier this dropped
      // category/agent, so the CSV didn't match the on-screen filter), paging
      // through instead of a single capped request that silently truncated.
      const base = {
        severity: filter.severity,
        status: filter.status,
        category: filter.category,
        agent: filter.agent,
      };
      const CHUNK = 500;
      const CAP = 5000; // guard against a runaway export on huge result sets
      const rows: Vulnerability[] = [];
      for (let off = 0; off < Math.min(total, CAP); off += CHUNK) {
        const page = await findingsApi.list({ ...base, limit: CHUNK, offset: off });
        rows.push(...page.items);
        if (page.items.length < CHUNK) break;
      }
      downloadCsv(
        `findings_${new Date().toISOString().slice(0, 10)}.csv`,
        findingsToCsv(rows),
      );
      if (rows.length < total) {
        pushNote({
          kind: "warning",
          title: "Export truncated",
          message: `Exported the first ${rows.length.toLocaleString()} of ${total.toLocaleString()} findings. Narrow the filters to export the rest.`,
        });
      } else {
        pushNote({
          kind: "success",
          title: "CSV exported",
          message: `${rows.length.toLocaleString()} finding${rows.length === 1 ? "" : "s"} exported.`,
        });
      }
    } catch {
      pushNote({
        kind: "error",
        title: "Export failed",
        message: "Could not export findings to CSV.",
      });
    } finally {
      setExporting(false);
    }
  }

  const toggleSeverity = (s: Severity) => {
    setOffset(0);
    setSeverities((prev) => {
      const next = new Set(prev);
      if (next.has(s)) next.delete(s);
      else next.add(s);
      return next;
    });
  };

  const toggleStatus = (s: FindingStatus) => {
    setOffset(0);
    setStatuses((prev) => {
      const next = new Set(prev);
      if (next.has(s)) next.delete(s);
      else next.add(s);
      return next;
    });
  };

  const clearAll = () => {
    setSeverities(new Set());
    setStatuses(new Set());
    setCategory(null);
    setAgent(null);
    setOffset(0);
  };

  const toggleCategory = (c: string) => {
    setOffset(0);
    setCategory((prev) => (prev === c ? null : c));
  };

  const toggleAgent = (a: string) => {
    setOffset(0);
    setAgent((prev) => (prev === a ? null : a));
  };

  return (
    <div>
      <PageHeader
        title="Findings"
        subtitle={
          isLoading
            ? "Loading vulnerabilities…"
            : `${total} vulnerabilit${total === 1 ? "y" : "ies"} across all campaigns`
        }
        actions={
          <>
            <div className="flex overflow-hidden rounded-sm border border-border">
              <button
                type="button"
                onClick={() => setView("table")}
                title="Table view"
                className={`flex items-center gap-1 px-2 py-1 font-mono text-[0.625rem] uppercase tracking-widest transition-colors ${
                  view === "table"
                    ? "bg-cyan/20 text-cyan"
                    : "text-text-muted hover:text-text-sec"
                }`}
              >
                <Table2 className="h-3.5 w-3.5" /> Table
              </button>
              <button
                type="button"
                onClick={() => setView("board")}
                title="Status board"
                className={`flex items-center gap-1 px-2 py-1 font-mono text-[0.625rem] uppercase tracking-widest transition-colors ${
                  view === "board"
                    ? "bg-cyan/20 text-cyan"
                    : "text-text-muted hover:text-text-sec"
                }`}
              >
                <LayoutGrid className="h-3.5 w-3.5" /> Board
              </button>
            </div>
            <Button
              variant="secondary"
              size="sm"
              onClick={exportCsv}
              disabled={exporting || total === 0}
            >
              <Download className="h-4 w-4" />
              {exporting ? "Exporting…" : "Export CSV"}
            </Button>
          </>
        }
      />

      <FindingsAnalytics
        summary={summary}
        loading={summaryQuery.isFetching}
        activeCategory={category}
        activeAgent={agent}
        onToggleCategory={toggleCategory}
        onToggleAgent={toggleAgent}
      />

      <FilterBar hasActive={hasActive} onClear={clearAll}>
        <FilterGroup
          label="Severity"
          options={SEVERITY_ORDER.map((s) => ({
            value: s,
            label: SEVERITY_LABEL[s],
            color: SEVERITY_COLOR[s],
          }))}
          selected={severities}
          onToggle={toggleSeverity}
        />
        <FilterGroup
          label="Status"
          options={FINDING_STATUSES.map((s) => ({
            value: s,
            label: findingStatusMeta(s).label,
            color: findingStatusMeta(s).color,
          }))}
          selected={statuses}
          onToggle={toggleStatus}
        />
      </FilterBar>

      {(view === "table" || category || agent) && (
        <div className="mb-3 flex flex-wrap items-center gap-2">
          {view === "table" && (
            <label className="flex items-center gap-1.5 font-mono text-[0.625rem] uppercase tracking-widest text-text-muted">
              Group
              <select
                value={groupBy}
                onChange={(e) => setGroupBy(e.target.value as GroupBy | "none")}
                className="rounded-lg border border-border bg-surface px-2 py-1 font-mono text-xs text-text-primary focus:border-cyan focus:outline-none"
              >
                <option value="none">None</option>
                <option value="severity">Severity</option>
                <option value="category">Category</option>
                <option value="host">Host</option>
                <option value="agent">Agent</option>
              </select>
            </label>
          )}
          {category && (
            <FacetChip
              label="Category"
              value={category}
              onClear={() => {
                setCategory(null);
                setOffset(0);
              }}
            />
          )}
          {agent && (
            <FacetChip
              label="Agent"
              value={agent}
              onClear={() => {
                setAgent(null);
                setOffset(0);
              }}
            />
          )}
        </div>
      )}

      {view === "board" ? (
        <FindingsBoard
          items={bulkItems}
          isLoading={bulkQuery.isLoading}
          isError={bulkQuery.isError}
          onSelect={setSelected}
        />
      ) : groupBy !== "none" ? (
        <FindingsGrouped
          items={bulkItems}
          groupBy={groupBy}
          isLoading={bulkQuery.isLoading}
          isError={bulkQuery.isError}
          onSelect={setSelected}
        />
      ) : (
        <Panel flat className={isFetching ? "opacity-90 transition-opacity" : undefined}>
          <FindingsTable
            items={items}
            isLoading={isLoading}
            isError={isError}
            onSelect={setSelected}
          />
          <Pagination
            total={total}
            limit={PAGE_SIZE}
            offset={offset}
            onChange={setOffset}
          />
        </Panel>
      )}

      <FindingDrawer finding={selected} onClose={() => setSelected(null)} />
    </div>
  );
}

function FacetChip({
  label, value, onClear,
}: {
  label: string;
  value: string;
  onClear: () => void;
}) {
  return (
    <span className="inline-flex items-center gap-1.5 rounded-full border border-cyan/40 bg-cyan/10 px-2 py-1 font-mono text-[0.625rem] uppercase tracking-widest text-cyan">
      <span className="text-text-muted">{label}:</span>
      {value}
      <button
        type="button"
        onClick={onClear}
        aria-label={`Clear ${label} filter`}
        className="text-cyan/70 transition-colors hover:text-cyan"
      >
        ✕
      </button>
    </span>
  );
}
