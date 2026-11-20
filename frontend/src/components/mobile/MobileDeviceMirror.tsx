/**
 * MobileDeviceMirror — ADB device discovery + live auto-mirror grid.
 *
 * Self-contained: discovers connected devices (via MobileDevicePanel), auto-
 * mirrors every device adb reports, and lets the operator toggle / interact
 * with each one. Shared by the Launch surface AND a live campaign's "Device
 * Mirror" tab so an Android engagement can be watched or driven from either.
 */
import { useCallback, useRef, useState } from "react";
import { Smartphone } from "lucide-react";
import { MobileDevicePanel } from "@/components/mobile/MobileDevicePanel";
import { DeviceMirror } from "@/components/mobile/DeviceMirror";

interface Props {
  /** Heading shown above the device panel. */
  title?: string;
}

export function MobileDeviceMirror({ title = "Mobile Device Mirror" }: Props) {
  const [mirrored, setMirrored] = useState<string[]>([]);
  // Serials already auto-added once, so a user who taps "Stop Mirror" isn't
  // fought by the 3 s device poll re-adding it.
  const seenRef = useRef<Set<string>>(new Set());

  // Auto-mirror every connected device: add freshly-seen serials, drop ones
  // that disconnected, and keep user toggles sticky.
  const handleDevices = useCallback((connected: string[]) => {
    setMirrored((prev) => {
      const stillConnected = prev.filter((s) => connected.includes(s));
      const additions = connected.filter(
        (s) => !seenRef.current.has(s) && !stillConnected.includes(s),
      );
      seenRef.current = new Set(connected);
      const next = additions.length
        ? [...stillConnected, ...additions]
        : stillConnected;
      // Bail out if nothing actually changed (avoids a re-render every poll).
      if (next.length === prev.length && next.every((s, i) => s === prev[i])) {
        return prev;
      }
      return next;
    });
  }, []);

  const toggle = useCallback((serial: string) => {
    setMirrored((prev) =>
      prev.includes(serial)
        ? prev.filter((s) => s !== serial)
        : [...prev, serial],
    );
  }, []);

  return (
    <div className="flex flex-col gap-4 rounded-hud border border-border bg-surface p-4">
      <div className="flex items-center gap-2">
        <Smartphone className="h-4 w-4 text-cyan" />
        <h3 className="font-display text-xs font-bold uppercase tracking-widest text-text-primary">
          {title}
        </h3>
      </div>

      <MobileDevicePanel
        onToggleDevice={toggle}
        mirroredSerials={mirrored}
        onDevicesChange={handleDevices}
      />

      {mirrored.length > 0 ? (
        <div className="flex flex-wrap justify-center gap-6 border-t border-border pt-4">
          {mirrored.map((serial) => (
            <div key={serial} className="w-[300px]">
              <DeviceMirror serial={serial} />
            </div>
          ))}
        </div>
      ) : (
        <div className="flex min-h-[16rem] flex-col items-center justify-center gap-2 rounded border border-dashed border-border p-8 text-center">
          <Smartphone className="h-10 w-10 text-text-muted opacity-20" />
          <p className="text-xs text-text-muted">
            Waiting for a connected device to mirror…
          </p>
        </div>
      )}
    </div>
  );
}
