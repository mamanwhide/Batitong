import { create } from "zustand";

/**
 * Persisted user preferences. Each field is mirrored to its own localStorage
 * key so the low-level API client can read the API base without importing the
 * store (avoids a circular dependency).
 */

export const DEFAULT_API_BASE = "/api/v1";
const MIN_POLL_MS = 5_000;
const MAX_POLL_MS = 120_000;

const KEYS = {
  apiBaseUrl: "batitong.apiBaseUrl",
  notifyFindings: "batitong.notifyFindings",
  pollIntervalMs: "batitong.pollIntervalMs",
} as const;

function readString(key: string, fallback: string): string {
  try {
    return localStorage.getItem(key) ?? fallback;
  } catch {
    return fallback;
  }
}

function readBool(key: string, fallback: boolean): boolean {
  try {
    const v = localStorage.getItem(key);
    return v === null ? fallback : v === "true";
  } catch {
    return fallback;
  }
}

function readNumber(key: string, fallback: number): number {
  try {
    const v = localStorage.getItem(key);
    const n = v === null ? fallback : Number(v);
    return Number.isFinite(n) ? n : fallback;
  } catch {
    return fallback;
  }
}

function write(key: string, value: string): void {
  try {
    localStorage.setItem(key, value);
  } catch {
    /* storage unavailable (private mode) — keep in-memory only */
  }
}

interface SettingsState {
  /** Empty string means "use the default proxied base" (DEFAULT_API_BASE). */
  apiBaseUrl: string;
  notifyFindings: boolean;
  pollIntervalMs: number;
  setApiBaseUrl: (url: string) => void;
  setNotifyFindings: (on: boolean) => void;
  setPollIntervalMs: (ms: number) => void;
  reset: () => void;
}

export const useSettings = create<SettingsState>((set) => ({
  apiBaseUrl: readString(KEYS.apiBaseUrl, ""),
  notifyFindings: readBool(KEYS.notifyFindings, true),
  pollIntervalMs: readNumber(KEYS.pollIntervalMs, 10_000),

  setApiBaseUrl: (url) => {
    const trimmed = url.trim().replace(/\/+$/, "");
    write(KEYS.apiBaseUrl, trimmed);
    set({ apiBaseUrl: trimmed });
  },
  setNotifyFindings: (on) => {
    write(KEYS.notifyFindings, String(on));
    set({ notifyFindings: on });
  },
  setPollIntervalMs: (ms) => {
    const clamped = Math.min(MAX_POLL_MS, Math.max(MIN_POLL_MS, Math.round(ms)));
    write(KEYS.pollIntervalMs, String(clamped));
    set({ pollIntervalMs: clamped });
  },
  reset: () => {
    write(KEYS.apiBaseUrl, "");
    write(KEYS.notifyFindings, "true");
    write(KEYS.pollIntervalMs, "10000");
    set({ apiBaseUrl: "", notifyFindings: true, pollIntervalMs: 10_000 });
  },
}));

/** Read the effective HTTP API base directly from storage (no React needed). */
export function getApiBase(): string {
  const v = readString(KEYS.apiBaseUrl, "");
  return v || DEFAULT_API_BASE;
}
