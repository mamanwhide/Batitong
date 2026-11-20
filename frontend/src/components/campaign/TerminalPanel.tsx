import { useEffect, useRef, useState } from "react";
import { Terminal } from "@xterm/xterm";
import { FitAddon } from "@xterm/addon-fit";
import "@xterm/xterm/css/xterm.css";
import { ArrowDownToLine, Eraser } from "lucide-react";
import type { TerminalHandlers, TerminalMessage } from "@/api/terminal";
import { batitongBanner } from "@/lib/batitongBanner";
import { cn } from "@/lib/cn";

interface TerminalPanelProps {
  /** Stream identity — reconnects whenever this changes. */
  streamKey: string;
  /** Connect the WebSocket while true (e.g. campaign is live / launch running). */
  active: boolean;
  /** Open the underlying stream; returns an unsubscribe function. */
  connect: (handlers: TerminalHandlers) => () => void;
  /** Header label. */
  title?: string;
  /** Message written when `active` is false (stream not running). */
  endedMessage?: string;
  /** Optional context line shown under the Batitong boot banner (e.g. mode · target · model). */
  bannerSubtitle?: string;
}

type ConnState = "connecting" | "live" | "disconnected";

const CONN_META: Record<ConnState, { color: string; label: string; pulse: boolean }> = {
  connecting: { color: "var(--amber)", label: "CONNECTING", pulse: true },
  live: { color: "var(--term-green)", label: "STREAMING", pulse: true },
  disconnected: { color: "var(--text-muted)", label: "DISCONNECTED", pulse: false },
};

const THEME = {
  background: "#000000",
  foreground: "#33ff33",
  cursor: "#33ff33",
  cursorAccent: "#000000",
  selectionBackground: "#2a2e35",
  black: "#000000",
  green: "#33ff33",
  brightGreen: "#5dff5d",
  white: "#cfe8ee",
  brightWhite: "#ffffff",
  red: "#ff4256",
  yellow: "#ffab2e",
  cyan: "#00e5ff",
};

/**
 * Xterm.js terminal that streams raw tool output over a WebSocket.
 *
 * - phosphor-green on black (the "raw machine output" mental model)
 * - connection states: connecting / live / disconnected
 * - auto-scroll toggle; honors prefers-reduced-motion (cursor blink off)
 * - generic: the parent supplies the `connect` function (campaign or launch)
 * - lazy-loaded by the page so xterm stays out of the main bundle
 */
export function TerminalPanel({
  streamKey,
  active,
  connect,
  title = "TERMINAL STREAM",
  endedMessage = "── stream closed ──",
  bannerSubtitle,
}: TerminalPanelProps) {
  const mountRef = useRef<HTMLDivElement | null>(null);
  const termRef = useRef<Terminal | null>(null);
  const fitRef = useRef<FitAddon | null>(null);
  const autoScrollRef = useRef(true);
  const connectRef = useRef(connect);
  connectRef.current = connect;
  const bannerSubtitleRef = useRef(bannerSubtitle);
  bannerSubtitleRef.current = bannerSubtitle;

  const [conn, setConn] = useState<ConnState>(active ? "connecting" : "disconnected");
  const [autoScroll, setAutoScroll] = useState(true);

  // Initialize the terminal once.
  useEffect(() => {
    if (!mountRef.current) return;

    const reducedMotion = window.matchMedia?.(
      "(prefers-reduced-motion: reduce)",
    ).matches;

    const term = new Terminal({
      convertEol: true,
      cursorBlink: !reducedMotion,
      disableStdin: true,
      fontFamily: "'JetBrains Mono', 'IBM Plex Mono', monospace",
      fontSize: 12,
      lineHeight: 1.2,
      scrollback: 5000,
      theme: THEME,
    });
    const fit = new FitAddon();
    term.loadAddon(fit);
    term.open(mountRef.current);
    try {
      fit.fit();
    } catch {
      /* container not measured yet — resize observer will fit shortly */
    }

    termRef.current = term;
    fitRef.current = fit;

    const resizeObserver = new ResizeObserver(() => {
      try {
        fit.fit();
      } catch {
        /* ignore transient measure errors */
      }
    });
    resizeObserver.observe(mountRef.current);

    return () => {
      resizeObserver.disconnect();
      term.dispose();
      termRef.current = null;
      fitRef.current = null;
    };
  }, []);

  // Keep a ref of the auto-scroll flag for use inside the message handler.
  useEffect(() => {
    autoScrollRef.current = autoScroll;
    if (autoScroll) termRef.current?.scrollToBottom();
  }, [autoScroll]);

  // Manage the WebSocket subscription.
  useEffect(() => {
    const term = termRef.current;
    if (!term) return;
    if (!active) {
      setConn("disconnected");
      term.writeln(`\x1b[90m${endedMessage}\x1b[0m`);
      return;
    }

    setConn("connecting");
    // Boot the live console into the Batitong TUI banner, THEN stream output.
    term.reset();
    term.write(batitongBanner(bannerSubtitleRef.current));
    const handle = (msg: TerminalMessage) => {
      const t = termRef.current;
      if (!t) return;
      switch (msg.type) {
        case "status":
          t.writeln(`\x1b[90m[${msg.message}]\x1b[0m`);
          break;
        case "output":
          t.write(msg.data);
          break;
        case "done":
          t.writeln(`\x1b[90m── stream finished (${msg.status}) ──\x1b[0m`);
          setConn("disconnected");
          break;
        case "error":
          t.writeln(`\x1b[31m[error] ${msg.message}\x1b[0m`);
          setConn("disconnected");
          break;
      }
      if (autoScrollRef.current) t.scrollToBottom();
    };

    const unsubscribe = connectRef.current({
      onOpen: () => setConn("live"),
      onMessage: handle,
      onClose: () => setConn("disconnected"),
      onError: () => setConn("disconnected"),
    });

    return () => unsubscribe();
  }, [streamKey, active, endedMessage]);

  const meta = CONN_META[conn];

  return (
    <div className="flex h-full min-h-0 flex-col rounded-hud border border-border bg-term-bg">
      <header className="flex items-center justify-between border-b border-border bg-surface px-4 py-2">
        <span className="flex items-center gap-2">
          <span className="hud-label">{title}</span>
          <span
            className={cn("live-dot", meta.pulse && "animate-pulse-live")}
            style={{ backgroundColor: meta.color, boxShadow: "none" }}
            aria-hidden
          />
          <span
            className="font-mono text-[0.625rem] uppercase tracking-widest"
            style={{ color: meta.color }}
            role="status"
          >
            {meta.label}
          </span>
        </span>
        <span className="flex items-center gap-1">
          <button
            type="button"
            onClick={() => setAutoScroll((v) => !v)}
            aria-pressed={autoScroll}
            title="Toggle auto-scroll"
            className={cn(
              "flex items-center gap-1 border px-2 py-1 font-mono text-[0.625rem] uppercase tracking-widest transition-colors",
              autoScroll
                ? "border-term-green/60 text-term-green"
                : "border-border text-text-muted hover:text-text-primary",
            )}
          >
            <ArrowDownToLine className="h-3 w-3" />
            Auto
          </button>
          <button
            type="button"
            onClick={() => termRef.current?.clear()}
            title="Clear terminal"
            aria-label="Clear terminal"
            className="flex items-center gap-1 rounded-md border border-border px-2 py-1 font-mono text-[0.625rem] uppercase tracking-widest text-text-muted transition-colors hover:text-text-primary"
          >
            <Eraser className="h-3 w-3" />
            Clear
          </button>
        </span>
      </header>
      <div ref={mountRef} className="min-h-0 flex-1 overflow-hidden p-2" />
    </div>
  );
}

export default TerminalPanel;
