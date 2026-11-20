import { NavLink } from "react-router-dom";
import {
  Crosshair,
  FileText,
  LayoutDashboard,
  Rocket,
  Settings,
  ShieldAlert,
  Radio,
  Terminal,
  PanelLeftClose,
  PanelLeftOpen,
} from "lucide-react";
import { cn } from "@/lib/cn";
import { useUi } from "@/store/ui";
import { useHealth } from "@/hooks/useHealth";

type NavItem = {
  to: string;
  label: string;
  icon: typeof LayoutDashboard;
  end?: boolean;
};

type NavSection = {
  /** Optional group label rendered as a non-interactive section header. */
  group?: string;
  items: NavItem[];
};

const NAV: NavSection[] = [
  {
    items: [{ to: "/", label: "Mission Control", icon: LayoutDashboard, end: true }],
  },
  {
    group: "Operations",
    items: [
      { to: "/campaigns", label: "Campaigns", icon: Crosshair },
      { to: "/launch", label: "Launch", icon: Rocket },
      { to: "/findings", label: "Findings", icon: ShieldAlert },
      { to: "/reports", label: "Reports", icon: FileText },
    ],
  },
  {
    items: [
      { to: "/prompt", label: "Prompt", icon: Terminal },
      { to: "/settings", label: "Settings", icon: Settings },
    ],
  },
];

export function Sidebar() {
  const collapsed = useUi((s) => s.sidebarCollapsed);
  const toggle = useUi((s) => s.toggleSidebar);
  const { data: health, isError } = useHealth();

  const healthy = !isError && health?.healthy;

  return (
    <aside
      className={cn(
        "flex h-full flex-col border-r transition-[width] duration-200",
        "border-[color:var(--sidebar-border)] bg-[color:var(--sidebar-bg)] text-[color:var(--sidebar-fg)]",
        collapsed ? "w-16" : "w-60",
      )}
    >
      {/* Brand */}
      <div className="flex h-16 items-center gap-3 border-b border-[color:var(--sidebar-border)] px-4">
        <img
          src="/batitong-logo.svg"
          alt="Batitong"
          className="h-8 w-8 shrink-0"
        />
        {!collapsed && (
          <span className="font-display text-lg font-extrabold tracking-[0.14em] text-white">
            BATITONG
          </span>
        )}
      </div>

      {/* Nav */}
      <nav className="flex-1 overflow-y-auto py-3" aria-label="Primary">
        {NAV.map((section, i) => (
          <div key={section.group ?? `section-${i}`} className={i > 0 ? "mt-4" : ""}>
            {section.group &&
              (collapsed ? (
                <div className="mx-3 mb-2 border-t border-[color:var(--sidebar-border)]" />
              ) : (
                <p className="px-3 pb-1.5 text-[0.625rem] font-semibold uppercase tracking-[0.14em] text-[color:var(--sidebar-muted)]">
                  {section.group}
                </p>
              ))}
            <ul className="flex flex-col gap-1 px-2">
              {section.items.map(({ to, label, icon: Icon, end }) => (
                <li key={to}>
                  <NavLink
                    to={to}
                    end={end}
                    title={collapsed ? label : undefined}
                    className={({ isActive }) =>
                      cn(
                        "group flex items-center gap-3 rounded-lg px-3 py-2.5 font-body text-sm font-medium transition-colors",
                        isActive
                          ? "bg-cyan text-white shadow-sm"
                          : "text-[color:var(--sidebar-fg)] hover:bg-[color:var(--sidebar-surface)] hover:text-white",
                      )
                    }
                  >
                    <Icon className="h-5 w-5 shrink-0" strokeWidth={1.75} />
                    {!collapsed && <span className="truncate">{label}</span>}
                  </NavLink>
                </li>
              ))}
            </ul>
          </div>
        ))}
      </nav>

      {/* Health footer */}
      <div className="border-t border-[color:var(--sidebar-border)] px-3 py-3">
        <div
          className={cn(
            "flex items-center gap-2.5",
            collapsed && "justify-center",
          )}
          title={healthy ? "Backend online" : "Backend unreachable"}
        >
          <Radio
            className={cn(
              "h-4 w-4 shrink-0",
              healthy ? "text-green" : "text-red",
            )}
          />
          {!collapsed && (
            <div className="min-w-0">
              <p className="text-[0.625rem] font-semibold uppercase tracking-[0.14em] leading-tight text-[color:var(--sidebar-muted)]">
                SYSTEM
              </p>
              <p
                className={cn(
                  "font-mono text-xs",
                  healthy ? "text-green" : "text-red",
                )}
              >
                {healthy ? "ONLINE" : "OFFLINE"}
              </p>
            </div>
          )}
        </div>

        <button
          onClick={toggle}
          className="mt-3 flex w-full items-center justify-center gap-2 rounded-lg border border-[color:var(--sidebar-border)] py-1.5 text-[color:var(--sidebar-muted)] transition-colors hover:border-[color:var(--sidebar-fg)] hover:text-white"
          aria-label={collapsed ? "Expand sidebar" : "Collapse sidebar"}
        >
          {collapsed ? (
            <PanelLeftOpen className="h-4 w-4" />
          ) : (
            <>
              <PanelLeftClose className="h-4 w-4" />
              <span className="font-mono text-[0.625rem] uppercase tracking-widest">
                Collapse
              </span>
            </>
          )}
        </button>
      </div>
    </aside>
  );
}
