/**
 * MobileTargetPicker — a VISIBLE, clickable picker of the targets adb reports
 * for a mobile assessment. Pick a connected device, then browse ONLY that
 * device's installed third-party app packages. Clicking any chip fills the
 * Launch target field (device serial or app package).
 */
import { useEffect, useMemo, useState } from "react";
import { Smartphone, Package, Search } from "lucide-react";
import type { MobileDeviceTargets } from "@/hooks/useMobileTargets";
import { cn } from "@/lib/cn";

interface Props {
  devices: MobileDeviceTargets[];
  value: string;
  onPick: (value: string) => void;
  loading?: boolean;
}

export function MobileTargetPicker({ devices, value, onPick, loading }: Props) {
  const [activeSerial, setActiveSerial] = useState<string | null>(null);
  const [filter, setFilter] = useState("");

  // Keep the active (browsed) device valid as devices come and go; default to
  // the first connected one.
  useEffect(() => {
    if (devices.length === 0) {
      if (activeSerial !== null) setActiveSerial(null);
      return;
    }
    if (!activeSerial || !devices.some((d) => d.serial === activeSerial)) {
      setActiveSerial(devices[0].serial);
    }
  }, [devices, activeSerial]);

  const active = devices.find((d) => d.serial === activeSerial) ?? null;

  const apps = useMemo(() => {
    const list = active?.packages ?? [];
    const f = filter.trim().toLowerCase();
    return f ? list.filter((p) => p.toLowerCase().includes(f)) : list;
  }, [active, filter]);

  const totalApps = devices.reduce((n, d) => n + d.packages.length, 0);

  if (loading && devices.length === 0) {
    return (
      <div className="mt-2 rounded border border-border bg-surface p-3 font-mono text-xs text-text-muted">
        Scanning connected devices for installed apps…
      </div>
    );
  }
  if (devices.length === 0) {
    return (
      <div className="mt-2 rounded border border-dashed border-border bg-surface p-3 font-mono text-xs text-text-muted">
        No ADB device detected — connect a device to list its apps as targets.
      </div>
    );
  }

  return (
    <div className="mt-2 flex flex-col gap-2 rounded border border-border bg-surface p-3">
      <div className="flex items-center justify-between">
        <span className="hud-label">Targets discovered via ADB</span>
        <span className="font-mono text-xs text-text-muted">
          {devices.length} device · {totalApps} apps
        </span>
      </div>

      {/* Device selector — choose which device's apps to browse (and target). */}
      <div className="flex flex-wrap gap-1.5">
        {devices.map((d) => (
          <button
            key={d.serial}
            type="button"
            onClick={() => {
              setActiveSerial(d.serial);
              setFilter("");
              onPick(d.serial);
            }}
            title={`${d.serial} — ${d.packages.length} apps`}
            className={cn(
              "inline-flex items-center gap-1 rounded border px-2 py-1 font-mono text-xs transition-colors",
              activeSerial === d.serial
                ? "border-cyan bg-cyan/10 text-cyan"
                : "border-border text-text-muted hover:border-cyan/40 hover:text-cyan",
            )}
          >
            <Smartphone className="h-3 w-3" />
            {d.model}
            <span className="opacity-60">({d.packages.length})</span>
          </button>
        ))}
      </div>

      {/* Filter — scoped to the active device. */}
      <div className="relative">
        <Search className="pointer-events-none absolute left-2 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-text-muted" />
        <input
          type="text"
          value={filter}
          onChange={(e) => setFilter(e.target.value)}
          placeholder={
            active ? `Filter ${active.model} apps…` : "Filter apps…"
          }
          className="w-full rounded border border-border bg-term-bg py-1.5 pl-7 pr-2 font-mono text-xs text-text-primary placeholder:text-text-muted focus:border-cyan focus:outline-none"
        />
      </div>

      {/* Apps of the ACTIVE device only. */}
      <div className="flex max-h-44 flex-wrap gap-1.5 overflow-y-auto">
        {apps.length === 0 ? (
          <span className="font-mono text-xs text-text-muted">
            {active && active.packages.length === 0
              ? `No third-party apps on ${active.model}.`
              : `No apps match “${filter}”.`}
          </span>
        ) : (
          apps.map((pkg) => (
            <button
              key={pkg}
              type="button"
              onClick={() => onPick(pkg)}
              className={cn(
                "inline-flex items-center gap-1 rounded border px-2 py-1 font-mono text-xs transition-colors",
                value === pkg
                  ? "border-cyan bg-cyan/10 text-cyan"
                  : "border-border text-text-muted hover:border-cyan/40 hover:text-cyan",
              )}
            >
              <Package className="h-3 w-3 shrink-0" />
              {pkg}
            </button>
          ))
        )}
      </div>
    </div>
  );
}
