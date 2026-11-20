import { API_BASE } from "./client";
import { getAuthToken } from "@/store/auth";

/** Message envelopes emitted by the backend terminal WebSockets. */
export type TerminalMessage =
  | { type: "status"; message: string }
  | { type: "output"; data: string }
  | { type: "done"; status: string }
  | { type: "error"; message: string };

export interface TerminalHandlers {
  onMessage: (msg: TerminalMessage) => void;
  onOpen?: () => void;
  onClose?: () => void;
  onError?: () => void;
}

/** Build an absolute ws:// (or wss://) URL for a same-origin API path. */
function wsUrl(path: string): string {
  // API_BASE is a same-origin relative path ("/api/v1"); Vite proxies it
  // (ws:true) in dev and it is same-origin in production.
  const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
  // Browsers can't set headers on a WebSocket handshake, so the bearer token
  // rides along as a query param (validated server-side before streaming).
  const token = getAuthToken();
  const auth = token ? `${path.includes("?") ? "&" : "?"}token=${encodeURIComponent(token)}` : "";
  return `${proto}//${window.location.host}${API_BASE}${path}${auth}`;
}

/** Open a terminal WebSocket at the given API path. Returns a close function. */
function openTerminal(path: string, handlers: TerminalHandlers): () => void {
  let socket: WebSocket | null = null;
  let closed = false;

  try {
    socket = new WebSocket(wsUrl(path));
  } catch {
    handlers.onError?.();
    return () => {};
  }

  socket.onopen = () => handlers.onOpen?.();
  socket.onerror = () => handlers.onError?.();
  socket.onclose = () => {
    if (!closed) handlers.onClose?.();
  };
  socket.onmessage = (e) => {
    try {
      handlers.onMessage(JSON.parse(e.data) as TerminalMessage);
    } catch {
      // Ignore non-JSON frames; the backend only ever sends JSON envelopes.
    }
  };

  return () => {
    closed = true;
    socket?.close();
  };
}

/** Stream raw tool output for a running campaign. */
export function subscribeTerminal(
  campaignId: string,
  handlers: TerminalHandlers,
): () => void {
  return openTerminal(
    `/campaigns/${encodeURIComponent(campaignId)}/terminal`,
    handlers,
  );
}

/** Stream the live stdout/stderr of a freshly launched campaign. */
export function subscribeLaunchTerminal(
  launchId: string,
  handlers: TerminalHandlers,
): () => void {
  return openTerminal(
    `/launch/${encodeURIComponent(launchId)}/terminal`,
    handlers,
  );
}
