/**
 * Mobile Offsec API client
 *
 * Wraps the /api/v1/mobile/* endpoints (ADB bridge) served by web-api.
 * WebSocket helpers for logcat streaming are also exported here.
 */

import { api } from "@/api/client";
import type {
  AdbDevice,
  MobileInputRequest,
  MobileUpload,
  MobileAnalyzeResponse,
} from "@/types";
import { API_BASE } from "@/api/client";
import { getAuthToken } from "@/store/auth";

// ---------------------------------------------------------------------------
// REST
// ---------------------------------------------------------------------------

/** List ADB-connected Android devices (emulators + physical USB). */
export const mobileApi = {
  devices: () => api.get<AdbDevice[]>("/mobile/devices"),

  /**
   * Capture device screenshot — returns a URL for <img> src.
   *
   * <img> tags cannot send an Authorization header, so the dashboard token is
   * passed as a ?token= query param (the API allows this for this read-only
   * media route). An optional cacheBust value defeats browser image caching.
   */
  screenshotUrl: (serial: string, cacheBust?: number | string) => {
    const params = new URLSearchParams();
    const token = getAuthToken();
    if (token) params.set("token", token);
    if (cacheBust !== undefined) params.set("_t", String(cacheBust));
    const qs = params.toString();
    return `${API_BASE}/mobile/screenshot/${encodeURIComponent(serial)}${
      qs ? `?${qs}` : ""
    }`;
  },

  /** Send a touch / key / text event to the device. */
  sendInput: (serial: string, body: MobileInputRequest) =>
    api.post<{ ok: boolean; stderr: string }>(
      `/mobile/input/${encodeURIComponent(serial)}`,
      body,
    ),

  /**
   * List installed app packages on a device (mobile assessment targets).
   * scope "third-party" (default) = user-installed apps only; "all" = +system.
   */
  packages: (serial: string, scope: "third-party" | "all" = "third-party") =>
    api.get<{
      serial: string;
      scope: string;
      packages: string[];
      error?: string;
    }>(
      `/mobile/packages/${encodeURIComponent(serial)}?scope=${scope}`,
    ),

  /**
   * Upload an APK/IPA/AAB artifact for analysis (multipart). Returns the stored
   * upload record (id, sha256, container path) used to launch the assessment.
   */
  uploadFile: (file: File) => {
    const form = new FormData();
    form.append("file", file);
    return api.postForm<MobileUpload>("/mobile/upload", form);
  },

  /** List previously uploaded app artifacts (most recent first). */
  uploads: () => api.get<MobileUpload[]>("/mobile/uploads"),

  /**
   * Launch an autonomous deep analysis (static + reverse) of an uploaded
   * artifact. Spawns opencode via the same machinery as a normal launch, so a
   * campaign + report are produced. Returns the launch handle for the console.
   */
  analyze: (body: {
    upload_id: string;
    mode?: string;
    model?: string;
    notes?: string;
  }) => api.post<MobileAnalyzeResponse>("/mobile/analyze", body),
};

// ---------------------------------------------------------------------------
// WebSocket — logcat stream
// ---------------------------------------------------------------------------

/**
 * Build the logcat WebSocket URL.
 * The browser opens the WS connection itself; this just resolves the URL.
 *
 * @param serial  ADB device serial
 * @param tag     Optional tag filter (e.g. "MyApp")
 * @param level   Optional log level: V | D | I | W | E (default "V")
 */
export function logcatWsUrl(serial: string, tag = "", level = "V"): string {
  const proto = window.location.protocol === "https:" ? "wss" : "ws";
  const host = window.location.host;
  const url = `${proto}://${host}${API_BASE}/mobile/logcat/${encodeURIComponent(serial)}`;
  const params = new URLSearchParams();
  if (tag) params.set("tag", tag);
  if (level && level !== "V") params.set("level", level);
  // Browsers can't set headers on a WebSocket handshake, so the bearer token
  // rides along as a query param (validated server-side before streaming) —
  // same convention as terminal.ts's wsUrl() and the other authenticated
  // WebSocket/SSE streams.
  const token = getAuthToken();
  if (token) params.set("token", token);
  const qs = params.toString();
  return qs ? `${url}?${qs}` : url;
}
