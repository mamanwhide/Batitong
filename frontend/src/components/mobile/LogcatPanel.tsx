/**
 * LogcatPanel — streams adb logcat over WebSocket and renders it in a
 * virtual scrolling terminal-like view.
 */
import { useEffect, useRef, useState } from "react";
import { Terminal, Trash2, Filter } from "lucide-react";
import { logcatWsUrl } from "@/api/mobile";
import { cn } from "@/lib/cn";

const MAX_LINES = 2000;

const LEVEL_COLOR: Record<string, string> = {
  V: "text-text-muted",
  D: "text-blue-400",
  I: "text-green-400",
  W: "text-yellow-400",
  E: "text-red-400",
  F: "text-red-600",
};

function parseLevel(line: string): string {
  // logcat format: MM-DD HH:MM:SS.mmm PID TID LEVEL tag: msg
  const match = line.match(/^\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d+ +\d+ +\d+ ([VDIWEF]) /);
  return match ? match[1] : "V";
}

interface Props {
  serial: string;
}

export function LogcatPanel({ serial }: Props) {
  const [lines, setLines] = useState<string[]>([]);
  const [filter, setFilter] = useState("");
  const [level, setLevel] = useState("V");
  const [connected, setConnected] = useState(false);
  const bottomRef = useRef<HTMLDivElement>(null);
  const wsRef = useRef<WebSocket | null>(null);
  const autoScroll = useRef(true);

  const connect = () => {
    if (wsRef.current) {
      wsRef.current.close();
    }
    const url = logcatWsUrl(serial, filter, level);
    const ws = new WebSocket(url);
    wsRef.current = ws;

    ws.onopen = () => setConnected(true);
    ws.onclose = () => setConnected(false);
    ws.onerror = () => setConnected(false);
    ws.onmessage = (e) => {
      setLines((prev) => {
        const next = [...prev, e.data as string];
        return next.length > MAX_LINES ? next.slice(-MAX_LINES) : next;
      });
      if (autoScroll.current) {
        requestAnimationFrame(() => {
          bottomRef.current?.scrollIntoView({ behavior: "instant" });
        });
      }
    };
  };

  useEffect(() => {
    connect();
    return () => wsRef.current?.close();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [serial]);

  const filtered = filter
    ? lines.filter((l) => l.toLowerCase().includes(filter.toLowerCase()))
    : lines;

  return (
    <div className="flex flex-col gap-2 h-full">
      {/* Toolbar */}
      <div className="flex items-center gap-2">
        <Terminal className="h-4 w-4 shrink-0 text-text-muted" />
        <span className="text-xs font-semibold uppercase tracking-widest text-text-muted">
          Logcat
        </span>
        <span
          className={cn(
            "ml-1 h-2 w-2 rounded-full",
            connected ? "bg-green-400" : "bg-red-400",
          )}
        />
        <div className="ml-auto flex items-center gap-2">
          <Filter className="h-3 w-3 text-text-muted" />
          <input
            value={filter}
            onChange={(e) => setFilter(e.target.value)}
            placeholder="filter…"
            className="h-6 w-32 rounded border border-border bg-bg px-2 font-mono text-xs text-text-primary placeholder:text-text-muted focus:border-cyan focus:outline-none"
          />
          <select
            value={level}
            onChange={(e) => { setLevel(e.target.value); connect(); }}
            className="h-6 rounded border border-border bg-bg px-1 font-mono text-xs text-text-primary focus:border-cyan focus:outline-none"
          >
            {["V", "D", "I", "W", "E"].map((l) => (
              <option key={l} value={l}>{l}</option>
            ))}
          </select>
          <button
            onClick={() => setLines([])}
            title="Clear"
            className="flex items-center gap-1 text-xs text-text-muted hover:text-red-400"
          >
            <Trash2 className="h-3 w-3" />
          </button>
        </div>
      </div>

      {/* Log output */}
      <div
        className="flex-1 overflow-y-auto rounded border border-border bg-bg p-2 font-mono text-xs leading-relaxed"
        style={{ minHeight: 240, maxHeight: 360 }}
        onScroll={(e) => {
          const el = e.currentTarget;
          autoScroll.current = el.scrollTop + el.clientHeight >= el.scrollHeight - 10;
        }}
      >
        {filtered.length === 0 ? (
          <p className="text-text-muted opacity-50">
            {connected ? "Waiting for log output…" : "Disconnected — connect a device"}
          </p>
        ) : (
          filtered.map((line, i) => {
            const lvl = parseLevel(line);
            return (
              <div key={i} className={cn("whitespace-pre-wrap break-all", LEVEL_COLOR[lvl] ?? "text-text-muted")}>
                {line}
              </div>
            );
          })
        )}
        <div ref={bottomRef} />
      </div>
      <p className="text-right text-xs text-text-muted opacity-50">
        {lines.length} lines (cap {MAX_LINES})
      </p>
    </div>
  );
}
