import { useEffect, useMemo, useRef, useState } from "react";
import * as Dialog from "@radix-ui/react-dialog";
import { useNavigate } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import {
  Crosshair,
  FileText,
  LayoutDashboard,
  Rocket,
  Search,
  Settings,
  ShieldAlert,
  CornerDownLeft,
} from "lucide-react";
import type { ComponentType, CSSProperties } from "react";
import { campaignsApi } from "@/api/campaigns";
import { findingsApi } from "@/api/findings";
import { useCommandPalette } from "@/store/command-palette";
import { normalizeSeverity, SEVERITY_LABEL, SEVERITY_COLOR } from "@/lib/severity";
import { cn } from "@/lib/cn";

type IconType = ComponentType<{ className?: string; style?: CSSProperties }>;

interface CommandItem {
  id: string;
  group: string;
  label: string;
  sublabel?: string;
  icon: IconType;
  /** Accent color for the leading icon. */
  color?: string;
  to: string;
}

const NAV_ITEMS: CommandItem[] = [
  { id: "nav-dashboard", group: "Navigate", label: "Mission Control", icon: LayoutDashboard, to: "/" },
  { id: "nav-campaigns", group: "Navigate", label: "Campaigns", icon: Crosshair, to: "/campaigns" },
  { id: "nav-findings", group: "Navigate", label: "Findings", icon: ShieldAlert, to: "/findings" },
  { id: "nav-reports", group: "Navigate", label: "Reports", icon: FileText, to: "/reports" },
  { id: "nav-launch", group: "Navigate", label: "Launch Campaign", icon: Rocket, to: "/launch" },
  { id: "nav-settings", group: "Navigate", label: "Settings", icon: Settings, to: "/settings" },
];

export function CommandPalette() {
  const open = useCommandPalette((s) => s.open);
  const setOpen = useCommandPalette((s) => s.setOpen);

  return (
    <Dialog.Root open={open} onOpenChange={setOpen}>
      <Dialog.Portal>
        <Dialog.Overlay className="hud-overlay fixed inset-0 z-[60] bg-black/70" />
        <Dialog.Content
          className="fixed left-1/2 top-[12vh] z-[70] w-[min(40rem,92vw)] -translate-x-1/2 rounded-lg border border-border bg-surface shadow-hud focus:outline-none"
          aria-describedby={undefined}
        >
          <Dialog.Title className="sr-only">Command palette</Dialog.Title>
          {open && <PaletteBody onClose={() => setOpen(false)} />}
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  );
}

function PaletteBody({ onClose }: { onClose: () => void }) {
  const navigate = useNavigate();
  const [query, setQuery] = useState("");
  const [active, setActive] = useState(0);
  const listRef = useRef<HTMLUListElement>(null);

  const campaignsQuery = useQuery({
    queryKey: ["campaigns"],
    queryFn: campaignsApi.list,
    staleTime: 10_000,
  });
  const findingsQuery = useQuery({
    queryKey: ["findings", "palette"],
    queryFn: () => findingsApi.list({ limit: 50 }),
    staleTime: 10_000,
  });

  const items = useMemo<CommandItem[]>(() => {
    const campaignItems: CommandItem[] = (campaignsQuery.data ?? []).map((c) => ({
      id: `camp-${c.id}`,
      group: "Campaigns",
      label: c.target_host || c.target_ip || c.id,
      sublabel: `${c.methodology || "campaign"} · ${c.status}`,
      icon: Crosshair,
      color: c.status === "live" ? "var(--green)" : "var(--text-muted)",
      to: `/campaigns/${c.id}`,
    }));

    const findingItems: CommandItem[] = (findingsQuery.data?.items ?? []).map((f) => {
      const sev = normalizeSeverity(f.severity);
      return {
        id: `find-${f.id}`,
        group: "Findings",
        label: f.title,
        sublabel: `${SEVERITY_LABEL[sev]} · ${f.endpoint || f.category || "—"}`,
        icon: ShieldAlert,
        color: SEVERITY_COLOR[sev],
        to: `/campaigns/${f.campaign_id}`,
      };
    });

    return [...NAV_ITEMS, ...campaignItems, ...findingItems];
  }, [campaignsQuery.data, findingsQuery.data]);

  const results = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return items;
    return items.filter((it) =>
      `${it.label} ${it.sublabel ?? ""} ${it.group}`.toLowerCase().includes(q),
    );
  }, [items, query]);

  // Keep the active index in range as the result set changes.
  useEffect(() => {
    setActive((i) => (results.length === 0 ? 0 : Math.min(i, results.length - 1)));
  }, [results.length]);

  // Scroll the active option into view.
  useEffect(() => {
    const node = listRef.current?.querySelector<HTMLElement>(
      `[data-index="${active}"]`,
    );
    node?.scrollIntoView({ block: "nearest" });
  }, [active]);

  function select(item: CommandItem | undefined) {
    if (!item) return;
    onClose();
    navigate(item.to);
  }

  function onKeyDown(e: React.KeyboardEvent) {
    if (e.key === "ArrowDown") {
      e.preventDefault();
      setActive((i) => (results.length ? (i + 1) % results.length : 0));
    } else if (e.key === "ArrowUp") {
      e.preventDefault();
      setActive((i) => (results.length ? (i - 1 + results.length) % results.length : 0));
    } else if (e.key === "Enter") {
      e.preventDefault();
      select(results[active]);
    } else if (e.key === "Home") {
      e.preventDefault();
      setActive(0);
    } else if (e.key === "End") {
      e.preventDefault();
      setActive(Math.max(0, results.length - 1));
    }
  }

  const loading = campaignsQuery.isLoading || findingsQuery.isLoading;

  return (
    <div onKeyDown={onKeyDown}>
      {/* Search field */}
      <div className="flex items-center gap-3 border-b border-border px-4">
        <Search className="h-4 w-4 shrink-0 text-text-muted" aria-hidden />
        <input
          autoFocus
          type="text"
          role="combobox"
          aria-expanded
          aria-controls="command-list"
          aria-activedescendant={results[active]?.id}
          aria-label="Search campaigns, findings and pages"
          value={query}
          onChange={(e) => {
            setQuery(e.target.value);
            setActive(0);
          }}
          placeholder="Search campaigns, findings, pages…"
          className="h-12 w-full bg-transparent font-mono text-sm text-text-primary placeholder:text-text-muted focus:outline-none"
        />
        <kbd className="hidden shrink-0 rounded border border-border px-1.5 py-0.5 font-mono text-[0.625rem] text-text-muted sm:block">
          ESC
        </kbd>
      </div>

      {/* Results */}
      <ul
        ref={listRef}
        id="command-list"
        role="listbox"
        aria-label="Results"
        className="max-h-[50vh] overflow-y-auto py-2"
      >
        {results.length === 0 ? (
          <li className="px-4 py-8 text-center font-mono text-xs text-text-muted">
            {loading ? "Searching…" : `No matches for “${query}”`}
          </li>
        ) : (
          results.map((item, index) => {
            const prev = results[index - 1];
            const showGroup = !prev || prev.group !== item.group;
            const Icon = item.icon;
            const isActive = index === active;
            return (
              <li key={item.id}>
                {showGroup && (
                  <div className="px-4 pb-1 pt-3 font-mono text-[0.625rem] uppercase tracking-widest text-text-muted">
                    {item.group}
                  </div>
                )}
                <div
                  id={item.id}
                  role="option"
                  aria-selected={isActive}
                  data-index={index}
                  onMouseMove={() => setActive(index)}
                  onClick={() => select(item)}
                  className={cn(
                    "mx-2 flex cursor-pointer items-center gap-3 border-l-2 px-3 py-2 transition-colors",
                    isActive
                      ? "border-cyan bg-cyan/10"
                      : "border-transparent hover:bg-surface-alt",
                  )}
                >
                  <Icon
                    className="h-4 w-4 shrink-0"
                    style={{ color: item.color ?? "var(--text-sec)" }}
                  />
                  <div className="min-w-0 flex-1">
                    <p className="truncate text-sm text-text-primary">{item.label}</p>
                    {item.sublabel && (
                      <p className="truncate font-mono text-[0.6875rem] text-text-muted">
                        {item.sublabel}
                      </p>
                    )}
                  </div>
                  {isActive && (
                    <CornerDownLeft className="h-3.5 w-3.5 shrink-0 text-cyan" aria-hidden />
                  )}
                </div>
              </li>
            );
          })
        )}
      </ul>

      {/* Footer hint */}
      <div className="flex items-center gap-4 border-t border-border px-4 py-2 font-mono text-[0.625rem] uppercase tracking-widest text-text-muted">
        <span className="flex items-center gap-1">
          <kbd className="rounded border border-border px-1">↑</kbd>
          <kbd className="rounded border border-border px-1">↓</kbd>
          navigate
        </span>
        <span className="flex items-center gap-1">
          <kbd className="rounded border border-border px-1">↵</kbd>
          open
        </span>
        <span className="ml-auto">{results.length} results</span>
      </div>
    </div>
  );
}
