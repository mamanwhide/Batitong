import { useState } from "react";
import { Bell, Search, X, LogOut, Sun, Moon } from "lucide-react";
import { useQuery } from "@tanstack/react-query";
import { useNotifications } from "@/store/notifications";
import { useCommandPalette } from "@/store/command-palette";
import { useTheme } from "@/store/theme";
import { authApi } from "@/api/auth";
import { cn } from "@/lib/cn";
import { formatRelative } from "@/lib/format";

const KIND_COLOR: Record<string, string> = {
  info: "var(--cyan)",
  success: "var(--green)",
  warning: "var(--amber)",
  error: "var(--red)",
};

const IS_MAC =
  typeof navigator !== "undefined" && /mac/i.test(navigator.platform);
const SHORTCUT_HINT = IS_MAC ? "Cmd K" : "Ctrl K";

export function TopBar() {
  const [bellOpen, setBellOpen] = useState(false);
  const notifications = useNotifications((s) => s.items);
  const dismiss = useNotifications((s) => s.dismiss);
  const clear = useNotifications((s) => s.clear);
  const openPalette = useCommandPalette((s) => s.setOpen);
  const theme = useTheme((s) => s.theme);
  const toggleTheme = useTheme((s) => s.toggle);

  const authStatus = useQuery({
    queryKey: ["auth-status"],
    queryFn: authApi.status,
    staleTime: 60_000,
  });

  function logout() {
    authApi.logout();
    window.location.assign("/login");
  }

  return (
    <header className="relative flex h-16 items-center gap-4 border-b border-border bg-surface px-6">
      {/* Global search — opens the command palette */}
      <button
        type="button"
        onClick={() => openPalette(true)}
        className="group relative flex h-10 w-full max-w-md items-center gap-2 rounded-lg border border-border bg-bg px-3 text-left transition-colors hover:border-cyan focus:border-cyan focus:outline-none"
        aria-label="Open command palette to search"
        aria-keyshortcuts="Control+K Meta+K"
      >
        <Search className="h-4 w-4 shrink-0 text-text-muted group-hover:text-cyan" />
        <span className="flex-1 font-mono text-xs uppercase tracking-widest text-text-muted">
          Search findings, campaigns…
        </span>
        <kbd className="shrink-0 rounded border border-border px-1.5 py-0.5 font-mono text-[0.625rem] text-text-muted">
          {SHORTCUT_HINT}
        </kbd>
      </button>

      <div className="ml-auto flex items-center gap-3">
        {/* Notifications */}
        <div className="relative">
          <button
            onClick={() => setBellOpen((v) => !v)}
            className="relative flex h-10 w-10 items-center justify-center rounded-lg border border-border text-text-sec transition-colors hover:border-text-muted hover:text-text-primary"
            aria-label={`Notifications${notifications.length ? ` (${notifications.length} unread)` : ""}`}
            aria-expanded={bellOpen}
            aria-haspopup="true"
          >
            <Bell className="h-5 w-5" />
            {notifications.length > 0 && (
              <span className="absolute -right-1 -top-1 flex h-4 min-w-4 items-center justify-center rounded-full bg-cyan px-1 font-mono text-[0.5rem] font-bold text-white">
                {notifications.length}
              </span>
            )}
          </button>

          {bellOpen && (
            <div className="absolute right-0 top-12 z-50 w-80 rounded-lg border border-border bg-surface shadow-card">
              <div className="flex items-center justify-between border-b border-border px-3 py-2">
                <span className="hud-label">NOTIFICATIONS</span>
                {notifications.length > 0 && (
                  <button
                    onClick={clear}
                    className="font-mono text-[0.625rem] uppercase tracking-widest text-text-muted hover:text-text-primary"
                  >
                    Clear all
                  </button>
                )}
              </div>
              <ul className="max-h-80 overflow-y-auto">
                {notifications.length === 0 ? (
                  <li className="px-3 py-8 text-center text-xs text-text-muted">
                    No notifications
                  </li>
                ) : (
                  notifications.map((n) => (
                    <li
                      key={n.id}
                      className="flex items-start gap-2 border-b border-border/50 px-3 py-2.5 last:border-0"
                    >
                      <span
                        className="mt-1.5 h-2 w-2 shrink-0 rounded-full"
                        style={{ backgroundColor: KIND_COLOR[n.kind] }}
                      />
                      <div className="min-w-0 flex-1">
                        <p className="text-sm text-text-primary">{n.title}</p>
                        {n.message && (
                          <p className="text-xs text-text-muted">{n.message}</p>
                        )}
                        <p className="mt-0.5 font-mono text-[0.625rem] text-text-muted">
                          {formatRelative(new Date(n.createdAt).toISOString())}
                        </p>
                      </div>
                      <button
                        onClick={() => dismiss(n.id)}
                        className="text-text-muted hover:text-text-primary"
                        aria-label="Dismiss"
                      >
                        <X className="h-3.5 w-3.5" />
                      </button>
                    </li>
                  ))
                )}
              </ul>
            </div>
          )}
        </div>

        {/* Day / Night theme toggle */}
        <button
          type="button"
          onClick={toggleTheme}
          className="flex h-10 w-10 items-center justify-center rounded-lg border border-border text-text-sec transition-colors hover:border-cyan hover:text-cyan"
          aria-label={`Switch to ${theme === "dark" ? "day" : "night"} mode`}
          title={theme === "dark" ? "Day mode" : "Night mode"}
        >
          {theme === "dark" ? (
            <Sun className="h-5 w-5" />
          ) : (
            <Moon className="h-5 w-5" />
          )}
        </button>

        {/* Clock / status pill */}
        <div className={cn("hidden items-center gap-2 rounded-lg border border-border px-3 py-2 sm:flex")}>
          <span className="live-dot" />
          <span className="font-mono text-[0.625rem] uppercase tracking-widest text-text-sec">
            OPERATIONAL
          </span>
        </div>

        {/* Logout — only shown when a password gate is active */}
        {authStatus.data?.auth_required && (
          <button
            type="button"
            onClick={logout}
            className="flex h-10 w-10 items-center justify-center rounded-lg border border-border text-text-sec transition-colors hover:border-red/60 hover:text-red"
            aria-label="Log out"
            title="Log out"
          >
            <LogOut className="h-5 w-5" />
          </button>
        )}
      </div>
    </header>
  );
}
