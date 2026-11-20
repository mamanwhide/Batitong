import { Suspense } from "react";
import { Outlet } from "react-router-dom";
import { Sidebar } from "./Sidebar";
import { TopBar } from "./TopBar";
import { SkipLink } from "@/components/a11y/SkipLink";
import { LiveAnnouncer } from "@/components/a11y/LiveAnnouncer";
import { CommandPalette } from "@/components/command/CommandPalette";
import { LoadingState } from "@/components/ui/States";
import { useGlobalShortcuts } from "@/hooks/useGlobalShortcuts";
import { useFindingsNotifier } from "@/hooks/useFindingsNotifier";

export function AppShell() {
  useGlobalShortcuts();
  useFindingsNotifier();

  return (
    <div className="flex h-screen w-full overflow-hidden bg-bg">
      <SkipLink />
      <Sidebar />
      <div className="flex min-w-0 flex-1 flex-col">
        <TopBar />
        <main
          id="main-content"
          tabIndex={-1}
          className="flex-1 overflow-y-auto focus:outline-none"
        >
          <div className="mx-auto max-w-shell px-6 py-6">
            <Suspense fallback={<LoadingState label="LOADING MODULE" />}>
              <Outlet />
            </Suspense>
          </div>
        </main>
      </div>

      <CommandPalette />
      <LiveAnnouncer />
    </div>
  );
}
