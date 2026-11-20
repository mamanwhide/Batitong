/**
 * Base HTTP client. In dev, Vite proxies /api -> http://127.0.0.1:8888.
 * In production the frontend is served from the same origin as the API.
 *
 * The base path is configurable from the Settings page (persisted to
 * localStorage); `getApiBase()` returns the override or this default.
 */

import { getApiBase } from "@/store/settings";
import { getAuthToken, clearAuthToken } from "@/store/auth";

/** Default proxied base. WebSocket URLs (terminal.ts) key off this constant. */
export const API_BASE = "/api/v1";

export class ApiError extends Error {
  constructor(
    public status: number,
    message: string,
  ) {
    super(message);
    this.name = "ApiError";
  }
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const token = getAuthToken();
  // For FormData bodies, let the browser set the multipart Content-Type (with
  // its boundary); forcing application/json here would corrupt the upload.
  const isForm = typeof FormData !== "undefined" && init?.body instanceof FormData;
  const res = await fetch(`${getApiBase()}${path}`, {
    ...init,
    headers: {
      ...(isForm ? {} : { "Content-Type": "application/json" }),
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
      ...(init?.headers ?? {}),
    },
  });

  if (!res.ok) {
    // Session invalid/expired: drop the token and bounce to the login page,
    // except for the login flow itself (so a wrong password shows inline).
    if (res.status === 401 && !path.startsWith("/auth/")) {
      clearAuthToken();
      if (typeof window !== "undefined" && window.location.pathname !== "/login") {
        window.location.assign("/login");
      }
    }
    let detail = res.statusText;
    try {
      const body = await res.json();
      detail = body.detail ?? detail;
    } catch {
      /* ignore non-JSON error bodies */
    }
    throw new ApiError(res.status, detail);
  }

  if (res.status === 204) return undefined as T;
  return (await res.json()) as T;
}

export const api = {
  get: <T>(path: string) => request<T>(path),
  post: <T>(path: string, body?: unknown) =>
    request<T>(path, {
      method: "POST",
      body: body === undefined ? undefined : JSON.stringify(body),
    }),
  delete: <T>(path: string) => request<T>(path, { method: "DELETE" }),
  /**
   * POST multipart/form-data (file uploads). The browser sets the multipart
   * boundary Content-Type itself, so `request` skips the JSON content-type.
   */
  postForm: <T>(path: string, form: FormData) =>
    request<T>(path, { method: "POST", body: form }),
};

/** Build a query string from a record, skipping empty values. */
export function qs(params: Record<string, string | number | undefined>): string {
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value === undefined || value === null || value === "") continue;
    search.set(key, String(value));
  }
  const str = search.toString();
  return str ? `?${str}` : "";
}