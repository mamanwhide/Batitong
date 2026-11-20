/**
 * MobileDevicePanel — polls /api/v1/mobile/devices every 3 s and renders a
 * card grid of ADB-connected Android devices.
 */
import { useEffect } from "react";
import { useQuery } from "@tanstack/react-query";
import {
  Smartphone,
  ShieldCheck,
  ShieldOff,
  Wifi,
  WifiOff,
  Cpu,
  RefreshCw,
  AlertTriangle,
} from "lucide-react";
import { mobileApi } from "@/api/mobile";
import type { AdbDevice } from "@/types";
import { cn } from "@/lib/cn";

interface Props {
  /** Toggle a device in/out of the live mirror set. */
  onToggleDevice: (serial: string) => void;
  /** Serials currently being mirrored. */
  mirroredSerials: string[];
  /** Reports the connected device serials whenever the list changes. */
  onDevicesChange?: (serials: string[]) => void;
}

function StateBadge({ state }: { state: string }) {
  const ok = state === "device";
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1 rounded px-2 py-0.5 text-xs font-mono font-semibold uppercase",
        ok
          ? "bg-cyan/10 text-cyan"
          : state === "offline"
            ? "bg-red-900/30 text-red-400"
            : "bg-yellow-900/30 text-yellow-400",
      )}
    >
      {ok ? <Wifi className="h-3 w-3" /> : <WifiOff className="h-3 w-3" />}
      {state}
    </span>
  );
}

function RootBadge({ rooted }: { rooted: boolean | null }) {
  if (rooted === null)
    return (
      <span className="inline-flex items-center gap-1 text-xs text-text-muted">
        <Cpu className="h-3 w-3" /> checking…
      </span>
    );
  return rooted ? (
    <span className="inline-flex items-center gap-1 text-xs font-semibold text-green-400">
      <ShieldCheck className="h-3 w-3" /> Rooted
    </span>
  ) : (
    <span className="inline-flex items-center gap-1 text-xs text-text-muted">
      <ShieldOff className="h-3 w-3" /> Not rooted
    </span>
  );
}

function FridaBadge({ ready }: { ready: boolean | null }) {
  if (ready === null) return null;
  return ready ? (
    <span className="inline-flex items-center gap-1 text-xs font-semibold text-purple-400">
      ⚡ Frida ready
    </span>
  ) : (
    <span className="inline-flex items-center gap-1 text-xs text-text-muted">
      ⚡ Frida: not running
    </span>
  );
}

function DeviceCard({
  device,
  selected,
  onSelect,
}: {
  device: AdbDevice;
  selected: boolean;
  onSelect: () => void;
}) {
  const connected = device.state === "device";
  return (
    <div
      onClick={connected ? onSelect : undefined}
      className={cn(
        "relative flex flex-col gap-3 rounded border p-4 transition-colors",
        connected ? "cursor-pointer hover:border-cyan/60" : "cursor-default opacity-60",
        selected ? "border-cyan bg-cyan/5" : "border-border bg-surface",
      )}
    >
      {selected && (
        <div className="absolute right-2 top-2 h-2 w-2 animate-pulse rounded-full bg-cyan" />
      )}
      <div className="flex items-center gap-3">
        <Smartphone className={cn("h-8 w-8 shrink-0", connected ? "text-cyan" : "text-text-muted")} />
        <div className="min-w-0">
          <p className="truncate font-mono text-sm font-semibold text-text-primary">
            {device.model || device.serial}
          </p>
          <p className="truncate font-mono text-xs text-text-muted">{device.serial}</p>
        </div>
      </div>
      <div className="flex flex-wrap items-center gap-2">
        <StateBadge state={device.state} />
        {connected && <RootBadge rooted={device.rooted} />}
        {connected && <FridaBadge ready={device.frida_ready} />}
      </div>
      {connected && (
        <button
          className={cn(
            "mt-1 w-full rounded border py-1 text-xs font-semibold transition-colors",
            selected
              ? "border-border bg-transparent text-text-muted hover:border-red/40 hover:text-red"
              : "border-cyan/40 bg-cyan/10 text-cyan hover:bg-cyan/20",
          )}
          onClick={(e) => {
            e.stopPropagation();
            onSelect();
          }}
        >
          {selected ? "Stop Mirror" : "Mirror Device"}
        </button>
      )}
    </div>
  );
}

export function MobileDevicePanel({ onToggleDevice, mirroredSerials, onDevicesChange }: Props) {
  const { data: devices, isLoading, error, refetch, isFetching } = useQuery({
    queryKey: ["mobile-devices"],
    queryFn: () => mobileApi.devices(),
    refetchInterval: 3000,
    retry: false,
  });

  const errorDevice = devices?.[0]?.error;

  // Report the connected serials upward (stable string key avoids churn) so the
  // launch surface can auto-mirror every device adb reports.
  const connectedKey = (devices ?? [])
    .filter((d) => d.state === "device" && !d.error)
    .map((d) => d.serial)
    .join(",");
  useEffect(() => {
    onDevicesChange?.(connectedKey ? connectedKey.split(",") : []);
  }, [connectedKey, onDevicesChange]);

  return (
    <section className="flex flex-col gap-4">
      {/* Header */}
      <div className="flex items-center justify-between">
        <div>
          <h2 className="font-display text-sm font-bold uppercase tracking-widest text-text-primary">
            ADB Devices
          </h2>
          <p className="mt-0.5 text-xs text-text-muted">
            Polling every 3 s — connect device via USB or start emulator
          </p>
        </div>
        <button
          onClick={() => refetch()}
          disabled={isFetching}
          className="flex items-center gap-1.5 rounded border border-border px-3 py-1.5 text-xs text-text-muted hover:border-cyan/40 hover:text-cyan disabled:opacity-50"
        >
          <RefreshCw className={cn("h-3 w-3", isFetching && "animate-spin")} />
          Refresh
        </button>
      </div>

      {/* Error / hint state */}
      {errorDevice && (
        <div className="flex items-start gap-2 rounded border border-yellow-800/40 bg-yellow-900/10 p-3 text-xs text-yellow-400">
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
          <div>
            <p className="font-semibold">ADB not available in toolbox container</p>
            <p className="mt-0.5 text-yellow-400/70">
              {devices?.[0]?.hint ?? "Rebuild the batitong image after adding android-platform-tools to the Dockerfile."}
            </p>
          </div>
        </div>
      )}

      {/* Loading */}
      {isLoading && !devices && (
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-3">
          {[0, 1].map((i) => (
            <div key={i} className="h-32 animate-pulse rounded border border-border bg-surface" />
          ))}
        </div>
      )}

      {/* Error (network) */}
      {error && !devices && (
        <p className="text-xs text-red-400">
          Cannot reach ADB bridge — is the web-api container running?
        </p>
      )}

      {/* Device grid */}
      {devices && !errorDevice && (
        <>
          {devices.length === 0 ? (
            <div className="flex flex-col items-center justify-center gap-3 rounded border border-border bg-surface p-10 text-center">
              <Smartphone className="h-12 w-12 text-text-muted opacity-40" />
              <p className="text-sm text-text-muted">No devices detected</p>
              <p className="text-xs text-text-muted opacity-60">
                Connect a USB device or start an Android emulator
              </p>
            </div>
          ) : (
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-3">
              {devices.map((dev) => (
                <DeviceCard
                  key={dev.serial}
                  device={dev}
                  selected={mirroredSerials.includes(dev.serial)}
                  onSelect={() => onToggleDevice(dev.serial)}
                />
              ))}
            </div>
          )}
        </>
      )}
    </section>
  );
}
