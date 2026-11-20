/**
 * Dashboard auth token storage.
 *
 * Kept in its own module (no imports from the API client) so the low-level
 * client can read the token without a circular dependency — mirrors how
 * settings.ts exposes the API base.
 */

const TOKEN_KEY = "batitong.authToken";

export function getAuthToken(): string {
  try {
    return localStorage.getItem(TOKEN_KEY) ?? "";
  } catch {
    return "";
  }
}

export function setAuthToken(token: string): void {
  try {
    localStorage.setItem(TOKEN_KEY, token);
  } catch {
    /* storage unavailable (private mode) — keep session in-memory only */
  }
}

export function clearAuthToken(): void {
  try {
    localStorage.removeItem(TOKEN_KEY);
  } catch {
    /* ignore */
  }
}
