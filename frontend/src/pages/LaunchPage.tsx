import { Suspense, lazy, useState } from "react";
import { useMutation } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { ArrowRight, Terminal } from "lucide-react";
import { launchApi, type LaunchRequest, type LaunchResponse } from "@/api/system";
import { subscribeLaunchTerminal } from "@/api/terminal";
import { ApiError } from "@/api/client";
import { PageHeader } from "@/components/layout/PageHeader";
import { Panel } from "@/components/ui/Panel";
import { LoadingState } from "@/components/ui/States";
import { LaunchForm } from "@/components/launch/LaunchForm";
import { MobileLaunchSurface } from "@/components/mobile/MobileLaunchSurface";
import { useHealth } from "@/hooks/useHealth";
import { useNotifications } from "@/store/notifications";

// xterm is heavy — load the terminal only once a launch produces output.
const TerminalPanel = lazy(() =>
  import("@/components/campaign/TerminalPanel").then((m) => ({
    default: m.TerminalPanel,
  })),
);

/** Banner subtitle = the TARGET host only. NOT the mode — Batitong is broader
 * than any one discipline, so the banner never labels a run "PENTEST". */
function launchSubtitle(prompt: string): string {
  return /TARGET:\s*(\S+)/i.exec(prompt)?.[1] ?? "";
}

export function LaunchPage() {
  const [result, setResult] = useState<LaunchResponse | null>(null);
  const [surface, setSurface] = useState<"web" | "mobile" | "api">("web");
  const pushNote = useNotifications((s) => s.push);
  const health = useHealth();

  const launchAvailable = health.data?.launch_script_available ?? true;

  const mutation = useMutation({
    mutationFn: (req: LaunchRequest) => launchApi.launch(req),
    onSuccess: (data) => {
      setResult(data);
      pushNote({
        kind: "success",
        title: "Campaign launched",
        message: data.message,
      });
    },
    onError: (err) => {
      const message = err instanceof ApiError ? err.message : "Launch failed";
      pushNote({ kind: "error", title: "Launch failed", message });
    },
  });

  // Realtime launch console — streams whatever opencode is executing for this
  // launch. Kept visible on every surface (incl. Mobile) so the operator never
  // loses sight of the live agent output.
  const outputPanel = result ? (
    <Suspense
      fallback={
        <div className="flex h-full items-center justify-center rounded-hud border border-border bg-term-bg">
          <LoadingState label="LOADING TERMINAL" />
        </div>
      }
    >
      <TerminalPanel
        streamKey={result.launch_id}
        active
        connect={(h) => subscribeLaunchTerminal(result.launch_id, h)}
        title="LAUNCH OUTPUT"
        endedMessage="── awaiting launch ──"
        bannerSubtitle={launchSubtitle(result.prompt)}
      />
    </Suspense>
  ) : (
    <Panel label="LAUNCH OUTPUT" className="h-full">
      <div className="flex h-full items-center justify-center gap-2 bg-term-bg text-text-muted">
        <Terminal className="h-4 w-4" />
        <span className="font-mono text-xs">Awaiting launch…</span>
      </div>
    </Panel>
  );

  return (
    <div>
      <PageHeader
        title="Launch"
        subtitle="Spawn a new autonomous assessment"
        actions={
          result && (
            <Link to="/campaigns">
              <span className="inline-flex items-center gap-1.5 rounded-lg border border-cyan/60 bg-cyan/10 px-3 py-2 font-display text-xs uppercase tracking-wider text-cyan transition-colors hover:bg-cyan/20">
                View Campaigns <ArrowRight className="h-4 w-4" />
              </span>
            </Link>
          )
        }
      />

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <Panel label="NEW CAMPAIGN">
          <LaunchForm
            onLaunch={(req) => {
              setResult(null);
              mutation.mutate(req);
            }}
            pending={mutation.isPending}
            enabled={launchAvailable}
            onSurfaceChange={setSurface}
            disabledReason={
              launchAvailable
                ? undefined
                : "Launch script unavailable on the API host — cannot initiate."
            }
          />
        </Panel>

        {surface === "mobile" ? (
          <div className="flex flex-col gap-6">
            <MobileLaunchSurface onAnalysisLaunched={(r) => setResult(r)} />
            <div className="h-[24rem]">{outputPanel}</div>
          </div>
        ) : (
          <div className="h-[32rem]">{outputPanel}</div>
        )}
      </div>
    </div>
  );
}
