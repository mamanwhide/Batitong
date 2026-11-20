/**
 * DeviceMirror — screenshot polling + live interaction canvas.
 *
 * Strategy: poll GET /mobile/screenshot/{serial} (PNG from adb screencap)
 * every POLL_MS milliseconds and display on an <img>. On click, translate
 * canvas coordinates to device coordinates and POST /mobile/input (tap).
 *
 * This gives ~1-3 fps "pseudo-live" view — sufficient for security analysis.
 * Swipe is supported via mousedown+mouseup drag detection.
 */
import { useCallback, useEffect, useRef, useState } from "react";
import {
  ChevronLeft,
  Home,
  Square,
  Camera,
  RefreshCw,
  Pause,
  Play,
  Power,
} from "lucide-react";
import { mobileApi } from "@/api/mobile";
import { cn } from "@/lib/cn";

// ADB key codes for hardware buttons
const KEYCODE = {
  BACK: 4,
  HOME: 3,
  APP_SWITCH: 187,
  POWER: 26,
  WAKE: 224, // KEYCODE_WAKEUP — turns the screen ON (never off)
  VOLUME_UP: 24,
  VOLUME_DOWN: 25,
  ENTER: 66,
} as const;

// Android standard resolution (used for coordinate scaling)
const DEVICE_W = 1080;
const DEVICE_H = 1920;

const POLL_MS = 1200;

interface Props {
  serial: string;
  onScreenshot?: (dataUrl: string) => void;
}

export function DeviceMirror({ serial, onScreenshot }: Props) {
  const imgRef = useRef<HTMLImageElement>(null);
  const [src, setSrc] = useState<string>("");
  const [loading, setLoading] = useState(true);
  const [paused, setPaused] = useState(false);
  const [fps, setFps] = useState(0);
  const [dragStart, setDragStart] = useState<{ x: number; y: number } | null>(null);
  const frameCount = useRef(0);
  const fpsTimer = useRef<ReturnType<typeof setInterval> | null>(null);
  const pollTimer = useRef<ReturnType<typeof setTimeout> | null>(null);

  // FPS counter
  useEffect(() => {
    fpsTimer.current = setInterval(() => {
      setFps(frameCount.current);
      frameCount.current = 0;
    }, 1000);
    return () => {
      if (fpsTimer.current) clearInterval(fpsTimer.current);
    };
  }, []);

  // Screenshot poller
  const poll = useCallback(async () => {
    if (paused) return;
    try {
      const url = mobileApi.screenshotUrl(serial, Date.now());
      setSrc(url);
      setLoading(false);
      frameCount.current += 1;
    } catch {
      // ignore — device may be briefly unreachable
    }
    pollTimer.current = setTimeout(poll, POLL_MS);
  }, [serial, paused]);

  useEffect(() => {
    setLoading(true);
    poll();
    return () => {
      if (pollTimer.current) clearTimeout(pollTimer.current);
    };
  }, [poll]);

  // Wake the device once when a mirror session starts (or the target device
  // changes) so a dozing/off screen lights up — otherwise the mirror would
  // just show a black frame and look broken.
  useEffect(() => {
    mobileApi
      .sendInput(serial, { type: "keyevent", keycode: KEYCODE.WAKE })
      .catch(() => {
        /* device may be briefly unreachable — the poll will retry */
      });
  }, [serial]);

  // Coordinate translation: img-relative px → device px
  const toDeviceCoords = (
    clientX: number,
    clientY: number,
  ): { x: number; y: number } | null => {
    const el = imgRef.current;
    if (!el) return null;
    const rect = el.getBoundingClientRect();
    const relX = clientX - rect.left;
    const relY = clientY - rect.top;
    // Scale using the ACTUAL screenshot resolution (naturalWidth/Height) so
    // taps land correctly on any aspect ratio; fall back to the nominal size.
    const natW = el.naturalWidth || DEVICE_W;
    const natH = el.naturalHeight || DEVICE_H;
    const scaleX = natW / rect.width;
    const scaleY = natH / rect.height;
    return { x: Math.round(relX * scaleX), y: Math.round(relY * scaleY) };
  };

  const sendTap = async (cx: number, cy: number) => {
    const coords = toDeviceCoords(cx, cy);
    if (!coords) return;
    await mobileApi.sendInput(serial, { type: "tap", ...coords });
  };

  const sendSwipe = async (
    sx: number,
    sy: number,
    ex: number,
    ey: number,
  ) => {
    const start = toDeviceCoords(sx, sy);
    const end = toDeviceCoords(ex, ey);
    if (!start || !end) return;
    await mobileApi.sendInput(serial, {
      type: "swipe",
      x: start.x,
      y: start.y,
      x2: end.x,
      y2: end.y,
      duration: 300,
    });
  };

  const sendKey = async (keycode: number) => {
    await mobileApi.sendInput(serial, { type: "keyevent", keycode });
  };

  const takeScreenshot = () => {
    if (imgRef.current) {
      // Draw img onto canvas, export data URL
      const canvas = document.createElement("canvas");
      canvas.width = imgRef.current.naturalWidth;
      canvas.height = imgRef.current.naturalHeight;
      canvas.getContext("2d")?.drawImage(imgRef.current, 0, 0);
      const dataUrl = canvas.toDataURL("image/png");
      onScreenshot?.(dataUrl);
      // Also trigger a download
      const a = document.createElement("a");
      a.href = dataUrl;
      a.download = `screenshot-${serial}-${Date.now()}.png`;
      a.click();
    }
  };

  return (
    <div className="flex flex-col gap-3">
      {/* Status bar */}
      <div className="flex items-center justify-between text-xs text-text-muted">
        <span className="font-mono">{serial}</span>
        <div className="flex items-center gap-3">
          <span
            className={cn(
              "font-mono",
              fps > 0 ? "text-cyan" : "text-text-muted",
            )}
          >
            {fps} fps
          </span>
          <button
            onClick={() => setPaused((p) => !p)}
            className="flex items-center gap-1 rounded border border-border px-2 py-1 hover:border-cyan/40 hover:text-cyan"
          >
            {paused ? (
              <>
                <Play className="h-3 w-3" /> Resume
              </>
            ) : (
              <>
                <Pause className="h-3 w-3" /> Pause
              </>
            )}
          </button>
        </div>
      </div>

      {/* Mirror canvas */}
      <div className="relative flex justify-center">
        {loading && (
          <div className="absolute inset-0 flex items-center justify-center rounded bg-surface">
            <RefreshCw className="h-8 w-8 animate-spin text-text-muted" />
          </div>
        )}
        {/* Portrait phone frame */}
        <div
          className="relative overflow-hidden rounded-[2rem] border-4 border-neutral-700 bg-black shadow-2xl"
          style={{ width: 300, height: 640 }}
        >
          <img
            ref={imgRef}
            src={src}
            alt="Device screen"
            draggable={false}
            className="h-full w-full object-contain select-none"
            style={{ cursor: "crosshair" }}
            onMouseDown={(e) => {
              setDragStart({ x: e.clientX, y: e.clientY });
            }}
            onMouseUp={(e) => {
              if (!dragStart) return;
              const dx = Math.abs(e.clientX - dragStart.x);
              const dy = Math.abs(e.clientY - dragStart.y);
              if (dx < 8 && dy < 8) {
                // tap
                sendTap(e.clientX, e.clientY);
              } else {
                // swipe
                sendSwipe(dragStart.x, dragStart.y, e.clientX, e.clientY);
              }
              setDragStart(null);
            }}
            onMouseLeave={() => setDragStart(null)}
          />
        </div>
      </div>

      {/* Android hardware buttons */}
      <div className="flex items-center justify-center gap-6 py-2">
        <button
          title="Back (keycode 4)"
          onClick={() => sendKey(KEYCODE.BACK)}
          className="rounded-full border border-border p-2 text-text-muted hover:border-cyan/40 hover:text-cyan"
        >
          <ChevronLeft className="h-5 w-5" />
        </button>
        <button
          title="Home (keycode 3)"
          onClick={() => sendKey(KEYCODE.HOME)}
          className="rounded-full border border-border p-2 text-text-muted hover:border-cyan/40 hover:text-cyan"
        >
          <Home className="h-5 w-5" />
        </button>
        <button
          title="Recents (keycode 187)"
          onClick={() => sendKey(KEYCODE.APP_SWITCH)}
          className="rounded-full border border-border p-2 text-text-muted hover:border-cyan/40 hover:text-cyan"
        >
          <Square className="h-5 w-5" />
        </button>
        <button
          title="Screenshot"
          onClick={takeScreenshot}
          className="rounded-full border border-border p-2 text-text-muted hover:border-cyan/40 hover:text-cyan"
        >
          <Camera className="h-5 w-5" />
        </button>
        <button
          title="Wake screen (keycode 224)"
          onClick={() => sendKey(KEYCODE.WAKE)}
          className="rounded-full border border-border p-2 text-text-muted hover:border-cyan/40 hover:text-cyan"
        >
          <Power className="h-5 w-5" />
        </button>
      </div>

      <p className="text-center text-xs text-text-muted opacity-60">
        Click to tap · Click-drag to swipe · ~{POLL_MS}ms refresh
      </p>
    </div>
  );
}
