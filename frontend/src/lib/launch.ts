import type { LaunchRequest } from "@/api/system";

/** Hostname, IPv4, or CIDR — mirrors the backend `_SAFE_TARGET` allow-list. */
export const TARGET_RE =
  /^(?:https?:\/\/)?(?:[A-Za-z0-9_-]+\.)*[A-Za-z0-9_-]+(?:\/\d{1,2})?(?::\d{1,5})?$/;

export function isValidTarget(target: string): boolean {
  return TARGET_RE.test(target.trim());
}

/** Drop empty values and sanitize the way the backend does (no quotes/newlines). */
function cleanFlags(flags: Record<string, string>): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [key, raw] of Object.entries(flags)) {
    const value = raw.replace(/["\n]/g, "").trim();
    if (value) out[key] = value;
  }
  return out;
}

/**
 * Assemble the CLI prompt exactly as the backend will:
 *   TARGET: <target> KEY="value" KEY2="value2"
 */
export function buildPrompt(target: string, flags: Record<string, string>): string {
  const parts = [`TARGET: ${target.trim()}`];
  for (const [key, value] of Object.entries(cleanFlags(flags))) {
    parts.push(`${key}="${value}"`);
  }
  return parts.join(" ");
}

/** Build the request body sent to POST /launch. */
export function buildLaunchRequest(
  target: string,
  flags: Record<string, string>,
): LaunchRequest {
  const cleaned = cleanFlags(flags);
  return {
    target: target.trim(),
    flags: Object.keys(cleaned).length ? cleaned : undefined,
  };
}
