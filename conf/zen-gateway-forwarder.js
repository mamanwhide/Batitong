#!/usr/bin/env bun
/**
 * Local loopback reverse-proxy for OpenCode v1.18.35's built-in "opencode"
 * zero-cost provider (https://opencode.ai/zen/v1), fixing two confirmed
 * upstream gateway defects that otherwise abort every multi-step campaign
 * right after `step=0`:
 *
 *   1. Burst "FreeUsageLimitError" (HTTP 429) on step>=1 of an agentic loop.
 *      Batitong's system prompt + 43 MCP tool schemas is ~74k tokens. The
 *      free-tier gateway tracks an UNCACHED-prompt-token burst quota keyed
 *      by the `x-opencode-session` / `x-opencode-session-id` header. The
 *      very first call for a brand-new session id always gets a KV-cache
 *      MISS (succeeds, ~74k uncached tokens charged to that id's quota),
 *      but the very next call reusing the SAME session id -- unless its
 *      prompt prefix matches byte-for-byte what is already cached for that
 *      id -- is ALSO mostly uncached (new reasoning/tool-call content) and
 *      gets rejected 429 before any completion tokens are produced.
 *      Verified empirically (2026-11-19): identical payloads replayed with
 *      a FRESH, correctly-shaped session id on every hop reach step=6+
 *      (full recon: DNS, port-scan, HTTP fingerprint, crawl, endpoint
 *      probing) with zero 429s, while the exact same payloads replayed on
 *      the CLI's own single reused session id fail at step=1 every time.
 *      Fix: rewrite the session header to a fresh, validly-shaped id
 *      (`ses_<9-hex>ffe<14-base62>`) on every forwarded request. The CLI's
 *      OWN local session bookkeeping (SQLite, UI, resume) is untouched --
 *      only the header sent upstream is rotated.
 *
 *   2. HTTP 400 "Extra inputs are not permitted, field: 'id'" from the
 *      backend `mai-api-*` worker tier. opencode v1.18.35 puts a stray
 *      top-level `id` field (the agent name, e.g. "pentest") in the
 *      OpenAI-compatible request body; the Pydantic-validated routing
 *      tier rejects it outright. Stripped before forwarding.
 *
 * Composes with the existing proxy chain (conf/egress-forwarder.py +
 * mcp/api/proxy_pool.py / the Settings -> Proxy Chain panel), which is the
 * mitigation for the DIFFERENT failure mode this forwarder's own session
 * rotation cannot fix: genuine IP/account-level daily quota exhaustion
 * (every fresh session id ALSO gets 429 -- confirmed live on 2026-11-20).
 *
 * IMPORTANT (fixed 2026-11-20): this forwarder is a PERSISTENT daemon
 * started once by apply-settings.sh at container boot. It is NOT a child
 * of the per-launch `opencode run` process, so it never inherited the
 * per-launch HTTP_PROXY/HTTPS_PROXY env vars `_child_env_with_proxy()`
 * sets in http_server.py for that subprocess -- and even if it had, those
 * vars are deliberately NO_PROXY-excluded for 127.0.0.1 (this forwarder's
 * own listen address), so the env-var path could never reach the REAL
 * network hop (forwarder -> opencode.ai) anyway. Composition is instead
 * done by reading the SAME shared `mcp/data/proxy_settings.json` that
 * `mcp/api/proxy_pool.py`'s Settings endpoints (`/api/v1/settings/proxies*`)
 * persist, which is bind-mounted into BOTH the `opencode` and `web-api`
 * containers from the same host directory (`./mcp/data`) -- so toggling
 * `direct_first` / `proxy_chain` / `off` or refreshing the verified pool in
 * the Settings UI takes effect on the VERY NEXT request, no restart needed.
 * This forwarder keeps its own lightweight in-memory cooldown ladder (it is
 * the only component that observes the real per-request 429s), independent
 * of (but policy-compatible with) `SmartProxyPool`'s own in-process state.
 * A static operator `HTTP_PROXY`/`HTTPS_PROXY` env var (e.g. set in
 * `.opencode.env`) is still honoured as a final fallback leg for
 * backward-compat with pre-2026-11-20 deployments.
 *
 * ADAPTIVE RE-VERIFICATION (dead/decayed proxy mitigation, added 2026-11-20):
 * free public proxies churn within minutes, so a pool verified once goes
 * stale fast. When THIS forwarder exhausts an entire egress ladder for a
 * request (direct + every verified proxy all failed), it touches a tiny
 * sentinel file (`.proxy_refresh_requested`, same shared `mcp/data`
 * directory as `proxy_settings.json`) that `http_server.py`'s
 * `_proxy_pool_maintainer` background watchdog polls every ~20s and
 * consumes to trigger an IMMEDIATE re-verification -- on top of that
 * watchdog's own independent proactive TTL/health-floor staleness checks.
 * No direct network call between the two containers is needed (`opencode`
 * runs on host networking, `web-api` is on an isolated bridge network with
 * no shared route) -- the shared bind-mounted directory is the only IPC.
 *
 * Loopback-only (127.0.0.1); never exposed outside the container network
 * namespace. Idempotent: a second invocation detects the live PID + port
 * and exits immediately (safe to invoke on every `apply-settings.sh` run /
 * container restart).
 */

import crypto from "crypto";
import fs from "fs";
import { redactJsonRequest, pruneVault } from "./redactor.js";

const LISTEN_HOST = "127.0.0.1";
const LISTEN_PORT = Number(process.env.BATITONG_ZEN_FORWARDER_PORT || 18885);
// Env override is primarily for isolated canary tests; production keeps the
// real Zen gateway.
const UPSTREAM = process.env.BATITONG_ZEN_UPSTREAM || "https://opencode.ai/zen/v1";
const RETRY_BASE_MS = 350;
const MAX_EGRESS_ATTEMPTS = 6;
// A dead proxy can accept the TCP connection and then never send response
// headers. Without a bound, one request can hang for the whole 300s CLI
// timeout and block the campaign. These are headers-only timers: once a
// response is returned, SSE streaming is not aborted.
const HEADERS_TIMEOUT_MS = Math.max(
  5000,
  Number(process.env.BATITONG_ZEN_HEADERS_TIMEOUT_MS || 45000)
);
const REQUEST_DEADLINE_MS = Math.max(
  15000,
  Number(process.env.BATITONG_ZEN_REQUEST_DEADLINE_MS || 120000)
);
// A2: bounded retry budget (sliding window) so a dead pool cannot turn every
// client request into a 6-hop retry storm.
const RETRY_BUDGET_WINDOW_MS = Math.max(
  10000,
  Number(process.env.BATITONG_ZEN_RETRY_BUDGET_WINDOW_MS || 60000)
);
const RETRY_BUDGET_RATIO = Math.min(
  1,
  Math.max(0, Number(process.env.BATITONG_ZEN_RETRY_BUDGET_RATIO || 0.25))
);
// Floor = one full default ladder (MAX_EGRESS_ATTEMPTS - 1 retries), so a
// single request can still reach the guaranteed DIRECT fallback; the budget
// only starts rejecting the Nth concurrent/rapid request.
const RETRY_BUDGET_MIN = Math.max(
  0,
  Number(process.env.BATITONG_ZEN_RETRY_BUDGET_MIN || MAX_EGRESS_ATTEMPTS - 1)
);
// A2: if EVERY attempted egress returns 429, treat it as account-level and
// stop hammering the pool for a short period. A newly added proxy still gets a
// chance after this expires (or after a forwarder restart).
const ACCOUNT_COOLDOWN_MS = Math.max(
  60000,
  Number(process.env.BATITONG_ZEN_ACCOUNT_COOLDOWN_MS || 5 * 60 * 1000)
);
// A2: optional sticky-per-campaign. Default OFF for Zen (requests are
// independent); enable with BATITONG_ZEN_STICKY=1 or "sticky": true in
// proxy_settings.json.
const STICKY_ENABLED_DEFAULT = process.env.BATITONG_ZEN_STICKY === "1";
const STICKY_TTL_MS = Math.max(
  60000,
  Number(process.env.BATITONG_ZEN_STICKY_TTL_MS || 30 * 60 * 1000)
);
// A1: active canary. L2 = real POST + SSE first token; L3 = sustained repeats.
// These run inside the broker (opencode host-network namespace), i.e. the SAME
// path real campaign traffic takes.
const CANARY_ENABLED_DEFAULT = process.env.BATITONG_ZEN_CANARY !== "0";
const CANARY_INTERVAL_MS = Math.max(
  60000,
  Number(process.env.BATITONG_ZEN_CANARY_INTERVAL_MS || 5 * 60 * 1000)
);
const CANARY_TIMEOUT_MS = Math.max(
  5000,
  Number(process.env.BATITONG_ZEN_CANARY_TIMEOUT_MS || 20000)
);
const CANARY_L3_REQUESTS = Math.max(
  2,
  Math.min(5, Number(process.env.BATITONG_ZEN_CANARY_L3_REQUESTS || 3))
);
const CANARY_L3_EVERY_MS = Math.max(
  60000,
  Number(process.env.BATITONG_ZEN_CANARY_L3_EVERY_MS || 30 * 60 * 1000)
);
const CANARY_CONCURRENCY = Math.max(
  1,
  Math.min(8, Number(process.env.BATITONG_ZEN_CANARY_CONCURRENCY || 3))
);
const CANARY_QUARANTINE_BASE_MS = Math.max(
  60000,
  Number(process.env.BATITONG_ZEN_QUARANTINE_BASE_MS || 5 * 60 * 1000)
);
const CANARY_MODEL = process.env.BATITONG_ZEN_CANARY_MODEL || "big-pickle";
const CANARY_STATE_PATH =
  process.env.BATITONG_PROXY_CANARY_PATH ||
  "/opt/batitong/mcp/server/data/proxy_canary.json";
const CANARY_SENTINEL_PATH =
  process.env.BATITONG_PROXY_CANARY_SENTINEL ||
  "/opt/batitong/mcp/server/data/.proxy_canary_requested";
const PID_FILE = "/var/run/opencode-zen-forwarder.pid";
const PROXY_SETTINGS_PATH =
  process.env.BATITONG_PROXY_SETTINGS_PATH ||
  "/opt/batitong/mcp/server/data/proxy_settings.json";
const PROXY_REFRESH_SENTINEL_PATH =
  process.env.BATITONG_PROXY_REFRESH_SENTINEL_PATH ||
  "/opt/batitong/mcp/server/data/.proxy_refresh_requested";
// Runtime cooldown snapshot shared with the web-api so the dashboard reflects
// what the data plane is actually doing (the two used to keep separate state).
const RUNTIME_STATE_PATH =
  process.env.BATITONG_PROXY_RUNTIME_PATH ||
  "/opt/batitong/mcp/server/data/proxy_runtime.json";
const RUNTIME_PERSIST_DEBOUNCE_MS = 1500;
const PROXY_STATE_TTL_MS = 2000;
// Mirrors mcp/api/proxy_pool.py's _QUOTA_COOLDOWN_SECONDS (3600s): once an
// egress (DIRECT or a specific proxy URL) gets a 429, skip it for this long
// before trying it again, so a dead egress isn't retried on every request.
const QUOTA_COOLDOWN_MS = 3600 * 1000;
// A transport error is not a quota event: use a short, progressive cooldown so
// a momentary network blip does not park DIRECT (or a healthy exit) for an hour.
const TRANSPORT_COOLDOWN_MS = 60 * 1000;
const TRANSPORT_COOLDOWN_MAX_MS = 15 * 60 * 1000;
// Local debounce so a burst of exhausted requests doesn't spam-write the
// sentinel file; http_server.py's watchdog polls every ~20s anyway.
const REFRESH_REQUEST_DEBOUNCE_MS = 15 * 1000;
let _lastRefreshRequestAt = 0;

/** Signals the Python-side `_proxy_pool_maintainer` watchdog (via the shared
 * mcp/data directory) that this request's ENTIRE egress ladder (direct + every
 * verified proxy) was exhausted, so the pool likely needs re-verification. */
function requestProxyRefresh() {
  const now = Date.now();
  if (now - _lastRefreshRequestAt < REFRESH_REQUEST_DEBOUNCE_MS) return;
  _lastRefreshRequestAt = now;
  try {
    fs.writeFileSync(PROXY_REFRESH_SENTINEL_PATH, String(now));
  } catch {
    // Best-effort only -- the proactive TTL/health-floor checks in
    // maybe_auto_refresh() still catch staleness even if this never lands.
  }
}

const HOP_BY_HOP = new Set([
  "host",
  "content-length",
  "connection",
  "keep-alive",
  "transfer-encoding",
  "upgrade",
  "proxy-connection",
]);

function genUpstreamSessionId() {
  // Mirrors OpenCode's own id shape: ses_<9 lowercase-hex>ffe<14 base62>
  const inv = ((~BigInt(Date.now())) & 0xfffffffffn).toString(16).padStart(9, "0");
  const chars = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
  let rand = "";
  for (let i = 0; i < 14; i++) rand += chars[crypto.randomInt(0, chars.length)];
  return `ses_${inv}ffe${rand}`;
}

function currentProxy() {
  const p =
    process.env.HTTPS_PROXY ||
    process.env.https_proxy ||
    process.env.HTTP_PROXY ||
    process.env.http_proxy;
  return p && p.trim() ? p.trim() : undefined;
}

// ---------------------------------------------------------------------------
// Proxy-chain composition: read the SAME mcp/data/proxy_settings.json that
// mcp/api/proxy_pool.py's SmartProxyPool persists (Settings -> Proxy Chain
// panel), and build an ordered egress ladder for THIS request honouring the
// operator's chosen mode (direct_first / proxy_chain / off).
// ---------------------------------------------------------------------------
let _proxyStateCache = { data: null, loadedAt: 0 };
const _cooldownUntil = new Map(); // key: "DIRECT" or a proxy URL -> epoch ms
const _transportFails = new Map(); // key -> consecutive transport failures
let _runtimePersistTimer = null;
let _budgetWindowStart = Date.now();
let _budgetRequests = 0;
let _budgetRetries = 0;
let _accountCooldownUntil = 0;
let _accountFailStreak = 0;
const _sticky = new Map(); // session key -> { url, expires_at }
let _lastAccountLogAt = 0;
let _canary = null;
let _canaryRunning = false;

function isEgressHealthy(key) {
  return Date.now() >= (_cooldownUntil.get(key) || 0);
}

function _rollBudgetWindow(now = Date.now()) {
  if (now - _budgetWindowStart >= RETRY_BUDGET_WINDOW_MS) {
    _budgetWindowStart = now;
    _budgetRequests = 0;
    _budgetRetries = 0;
  }
}

function noteRequest() {
  _rollBudgetWindow();
  _budgetRequests += 1;
}

function noteRetry() {
  _rollBudgetWindow();
  _budgetRetries += 1;
}

function retryBudgetRemaining() {
  _rollBudgetWindow();
  const allowance = Math.max(
    RETRY_BUDGET_MIN,
    Math.floor(_budgetRequests * RETRY_BUDGET_RATIO)
  );
  return Math.max(0, allowance - _budgetRetries);
}

function canRetry() {
  return retryBudgetRemaining() > 0;
}

function accountCooldownRemainingMs() {
  return Math.max(0, _accountCooldownUntil - Date.now());
}

function noteAccountSuccess() {
  _accountFailStreak = 0;
  if (_accountCooldownUntil > 0) {
    _accountCooldownUntil = 0;
    scheduleRuntimePersist();
  }
}

function noteAccountNonQuota() {
  // A transport/5xx outcome does not prove account-level exhaustion; reset the
  // consecutive all-429 streak so we do not misclassify on the next request.
  _accountFailStreak = 0;
}

function noteAccountExhausted(multiExitAll429, retryMs = 0) {
  _accountFailStreak += 1;
  if (multiExitAll429 || _accountFailStreak >= 2) {
    _accountCooldownUntil =
      Date.now() + Math.min(Math.max(ACCOUNT_COOLDOWN_MS, retryMs || 0), 3600 * 1000);
    scheduleRuntimePersist();
  }
}

function stickyEnabled() {
  const state = loadProxyState();
  const policy = state.policy;
  // A3: explicit file policy wins; null/absent falls back to legacy v1
  // `sticky` and then the env/default. Never silently disable env sticky.
  if (policy && typeof policy === "object" && typeof policy.sticky === "boolean") {
    return policy.sticky;
  }
  if (typeof state.sticky === "boolean") return state.sticky;
  return STICKY_ENABLED_DEFAULT;
}

function stickyTtlMs() {
  const state = loadProxyState();
  const policy = state.policy;
  const ttl = policy && policy.sticky_ttl_ms;
  if (Number.isFinite(Number(ttl)) && Number(ttl) > 0) {
    return Math.max(60000, Math.min(24 * 60 * 60 * 1000, Number(ttl)));
  }
  return STICKY_TTL_MS;
}

function stickyKeyFrom(req) {
  return (
    req.headers.get("x-opencode-session") ||
    req.headers.get("x-opencode-session-id") ||
    ""
  ).trim();
}

function getStickyProxy(key, healthyProxies) {
  if (!key || !stickyEnabled()) return null;
  const entry = _sticky.get(key);
  if (!entry) return null;
  if (entry.expires_at <= Date.now() || !healthyProxies.includes(entry.url)) {
    _sticky.delete(key);
    return null;
  }
  return entry.url;
}

function rememberSticky(key, egress) {
  if (!key || !stickyEnabled()) return;
  if (egress === null || egress === undefined) {
    _sticky.delete(key);
    return;
  }
  if (_sticky.size > 4096) _sticky.clear();
  _sticky.set(key, { url: egress, expires_at: Date.now() + stickyTtlMs() });
}

function clearSticky(key) {
  if (key) _sticky.delete(key);
}

function errorResponse(status, type, message, extra = {}) {
  return new Response(
    JSON.stringify({ type: "error", error: { type, message, ...extra } }),
    { status, headers: { "Content-Type": "application/json" } }
  );
}

function markEgressQuotaLimited(key, cooldownMs = QUOTA_COOLDOWN_MS) {
  _cooldownUntil.set(
    key,
    Date.now() + Math.max(60 * 1000, Number(cooldownMs) || QUOTA_COOLDOWN_MS)
  );
  scheduleRuntimePersist();
}

function markEgressTransportFailure(key) {
  const count = (_transportFails.get(key) || 0) + 1;
  _transportFails.set(key, count);
  _cooldownUntil.set(
    key,
    Date.now() + Math.min(TRANSPORT_COOLDOWN_MS * count, TRANSPORT_COOLDOWN_MAX_MS)
  );
  scheduleRuntimePersist();
}

function markEgressSuccess(key) {
  _cooldownUntil.delete(key);
  _transportFails.delete(key);
  scheduleRuntimePersist();
}

/** Never log proxy credentials (user:pass@host). */
function maskProxyUrl(url) {
  if (typeof url !== "string" || !url.includes("@")) return url;
  const schemeEnd = url.indexOf("://");
  const scheme = schemeEnd >= 0 ? url.slice(0, schemeEnd + 3) : "";
  const rest = schemeEnd >= 0 ? url.slice(schemeEnd + 3) : url;
  const at = rest.lastIndexOf("@");
  return at > 0 ? `${scheme}***@${rest.slice(at + 1)}` : url;
}

/** Parse RFC 7231 Retry-After (seconds or HTTP date), capped at one hour. */
function retryAfterMs(res) {
  const raw = res.headers.get("retry-after");
  if (!raw) return 0;
  const seconds = Number(raw);
  if (Number.isFinite(seconds) && seconds > 0) {
    return Math.min(seconds, 3600) * 1000;
  }
  const when = Date.parse(raw);
  if (Number.isFinite(when)) return Math.max(0, when - Date.now());
  return 0;
}

// ---------------------------------------------------------------------------
// A1: active canary (L2 POST+SSE, L3 sustained) + scoring/quarantine
// ---------------------------------------------------------------------------
function loadCanaryState() {
  if (_canary) return _canary;
  let data = null;
  try {
    data = JSON.parse(fs.readFileSync(CANARY_STATE_PATH, "utf8"));
  } catch {
    // missing/corrupt -> fresh
  }
  if (!data || typeof data !== "object") {
    data = { version: 1, updated_at: 0, proxies: {} };
  }
  if (!data.proxies || typeof data.proxies !== "object") data.proxies = {};
  _canary = data;
  return _canary;
}

function saveCanaryState() {
  const state = loadCanaryState();
  state.updated_at = Date.now();
  try {
    const tmp = `${CANARY_STATE_PATH}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(state));
    try {
      fs.chmodSync(tmp, 0o600);
    } catch {
      // best-effort
    }
    fs.renameSync(tmp, CANARY_STATE_PATH);
  } catch {
    // best-effort only
  }
}

function canaryEntry(url) {
  const entry = loadCanaryState().proxies[url];
  return entry && typeof entry === "object" ? entry : null;
}

function canaryScore(url) {
  const entry = canaryEntry(url);
  const score = Number(entry && entry.score);
  return Number.isFinite(score) ? score : 50;
}

function canaryTtfb(url) {
  const entry = canaryEntry(url);
  const ttfb = Number(entry && entry.ttfb_ms);
  return Number.isFinite(ttfb) ? ttfb : 99999;
}

function isCanaryQuarantined(url) {
  const entry = canaryEntry(url);
  return Number(entry && entry.quarantined_until) > Date.now();
}

function sourceRank(source) {
  const s = String(source || "");
  if (s === "custom") return 0;
  if (s.startsWith("direct-")) return 1;
  return 2;
}

function requireCanaryEnabled(state) {
  const policy = state.policy;
  if (
    policy &&
    typeof policy === "object" &&
    typeof policy.require_canary === "boolean"
  ) {
    return policy.require_canary;
  }
  return process.env.BATITONG_ZEN_REQUIRE_CANARY === "1";
}

/** Healthy proxies ordered by tier, then canary score, then TTFB. */
function orderedHealthyProxies(state) {
  const items = [];
  const verified = Array.isArray(state.verified_proxies) ? state.verified_proxies : [];
  const requireCanary = requireCanaryEnabled(state);
  verified.forEach((p, idx) => {
    if (!p || typeof p.url !== "string" || !p.url) return;
    if (!isEgressHealthy(p.url) || isCanaryQuarantined(p.url)) return;
    const entry = canaryEntry(p.url);
    // A known-failed exit must NOT become routable merely because its
    // quarantine timer expired. The scheduled canary may still re-probe it;
    // it is re-admitted only after a successful L2/L3 result.
    if (entry && entry.l2_ok === false) return;
    if (requireCanary && (!entry || entry.l2_ok !== true)) return;
    items.push({ url: p.url, source: String(p.source || "persisted"), idx });
  });
  items.sort(
    (a, b) =>
      sourceRank(a.source) - sourceRank(b.source) ||
      canaryScore(b.url) - canaryScore(a.url) ||
      canaryTtfb(a.url) - canaryTtfb(b.url) ||
      a.idx - b.idx
  );
  return items.map((item) => item.url);
}

function applyCanaryQuarantine() {
  const state = loadCanaryState();
  const ageMs = Date.now() - Number(state.updated_at || 0);
  if (ageMs > 2 * 3600 * 1000) return; // stale snapshot; do not trust it
  const now = Date.now();
  for (const [url, entry] of Object.entries(state.proxies || {})) {
    const until = Number(entry && entry.quarantined_until);
    if (until > now) _cooldownUntil.set(url, until);
  }
}

async function readFirstSse(res, timeoutMs) {
  const reader = res.body && res.body.getReader ? res.body.getReader() : null;
  if (!reader) return false;
  const decoder = new TextDecoder();
  const deadline = Date.now() + timeoutMs;
  let buf = "";
  try {
    while (Date.now() < deadline) {
      const { done, value } = await reader.read();
      if (done) break;
      buf += decoder.decode(value, { stream: true });
      if (buf.includes("data:")) {
        if (/"error"\s*:/.test(buf)) return false;
        return true;
      }
      if (buf.length > 65536) break;
    }
  } catch {
    return false;
  } finally {
    try {
      await reader.cancel();
    } catch {
      // ignore
    }
  }
  return false;
}

async function canaryFetch(proxyUrl, timeoutMs = CANARY_TIMEOUT_MS) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  const t0 = Date.now();
  try {
    const payload = {
      model: CANARY_MODEL,
      stream: true,
      max_tokens: 4,
      messages: [{ role: "user", content: "Reply with the single word: ok" }],
    };
    const res = await fetch(`${UPSTREAM}/chat/completions`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "text/event-stream",
        "User-Agent": "batitong-canary/1",
        "x-opencode-session": genUpstreamSessionId(),
      },
      body: JSON.stringify(payload),
      proxy: proxyUrl || false,
      signal: controller.signal,
    });
    const ttfbMs = Math.max(1, Date.now() - t0);
    if (res.status === 429) {
      const retryMs = retryAfterMs(res);
      await res.text().catch(() => {});
      return {
        ok: false,
        status: 429,
        ttfb_ms: ttfbMs,
        total_ms: ttfbMs,
        retry_after_ms: retryMs,
        error: "429",
      };
    }
    if (res.status !== 200) {
      await res.text().catch(() => {});
      return {
        ok: false,
        status: res.status,
        ttfb_ms: ttfbMs,
        total_ms: ttfbMs,
        error: `HTTP ${res.status}`,
      };
    }
    const ok = await readFirstSse(res, timeoutMs);
    return {
      ok,
      status: 200,
      ttfb_ms: ttfbMs,
      total_ms: Math.max(1, Date.now() - t0),
      error: ok ? null : "no SSE data",
    };
  } catch (err) {
    const elapsed = Math.max(1, Date.now() - t0);
    return {
      ok: false,
      status: 0,
      ttfb_ms: elapsed,
      total_ms: elapsed,
      error: String(err).slice(0, 160),
    };
  } finally {
    clearTimeout(timer);
  }
}

function updateCanaryScore(entry, ok, ttfbMs) {
  let score = Number(entry.score);
  if (!Number.isFinite(score)) score = 50;
  if (ok) {
    const latencyPenalty = Math.min(
      20,
      Math.max(0, (Number(ttfbMs || 0) - 1000) / 1000) * 4
    );
    entry.score = score * 0.8 + (100 - latencyPenalty) * 0.2;
    entry.consecutive_fail = 0;
    entry.quarantined_until = 0;
  } else {
    entry.score = score * 0.8;
    entry.consecutive_fail = Number(entry.consecutive_fail || 0) + 1;
    const factor = Math.min(4, entry.consecutive_fail);
    entry.quarantined_until = Date.now() + CANARY_QUARANTINE_BASE_MS * factor;
  }
  entry.score = Math.round(entry.score * 100) / 100;
}

async function runCanaryForProxy(url, force = false) {
  // Manual "Test canary" must be able to re-probe quarantined exits; the
  // scheduled cycle still respects quarantine/cooldown.
  if (!force && (!isEgressHealthy(url) || isCanaryQuarantined(url))) return null;
  const state = loadCanaryState();
  const entry =
    state.proxies[url] ||
    (state.proxies[url] = {
      url,
      score: 50,
      consecutive_fail: 0,
      quarantined_until: 0,
    });
  entry.url = url;

  const l2 = await canaryFetch(url, CANARY_TIMEOUT_MS);
  entry.last_checked_at = Date.now();
  entry.status = l2.status;
  entry.ttfb_ms = l2.ttfb_ms;
  entry.total_ms = l2.total_ms;
  entry.l2_ok = !!l2.ok;

  if (!l2.ok) {
    entry.last_fail_at = Date.now();
    entry.error = l2.error || `HTTP ${l2.status}`;
    updateCanaryScore(entry, false, 0);
    if (l2.status === 429) {
      const cooldownMs = Math.min(
        3600 * 1000,
        Math.max(60 * 1000, l2.retry_after_ms || QUOTA_COOLDOWN_MS)
      );
      entry.quarantined_until = Math.max(
        Number(entry.quarantined_until || 0),
        Date.now() + cooldownMs
      );
      markEgressQuotaLimited(url, cooldownMs);
    } else {
      markEgressTransportFailure(url);
    }
    saveCanaryState();
    console.log(
      `[canary] fail url=${maskProxyUrl(url)} status=${l2.status} error=${String(entry.error).slice(0, 120)}`
    );
    return false;
  }

  entry.last_ok_at = Date.now();
  entry.error = null;
  updateCanaryScore(entry, true, l2.ttfb_ms);
  markEgressSuccess(url);

  // L3: sustained sequential requests. Run on first sight and then every
  // CANARY_L3_EVERY_MS, not on every 5-minute L2 cycle.
  const lastL3 = Number(entry.last_l3_at || 0);
  if (!lastL3 || Date.now() - lastL3 >= CANARY_L3_EVERY_MS) {
    let l3ok = true;
    let l3ttfb = l2.ttfb_ms;
    let l3error = null;
    for (let i = 1; i < CANARY_L3_REQUESTS; i++) {
      await new Promise((resolve) => setTimeout(resolve, 250));
      const r = await canaryFetch(url, CANARY_TIMEOUT_MS);
      if (!r.ok) {
        l3ok = false;
        l3ttfb = Math.max(l3ttfb, r.ttfb_ms);
        l3error = r.error || `HTTP ${r.status}`;
        break;
      }
      l3ttfb = Math.max(l3ttfb, r.ttfb_ms);
    }
    entry.last_l3_at = Date.now();
    entry.l3_ok = l3ok;
    if (l3ok) {
      updateCanaryScore(entry, true, l3ttfb);
      entry.ttfb_ms = l3ttfb;
      entry.error = null;
      markEgressSuccess(url);
    } else {
      entry.last_fail_at = Date.now();
      entry.error = l3error || "L3 failed";
      updateCanaryScore(entry, false, l3ttfb);
      markEgressTransportFailure(url);
      console.log(
        `[canary] l3-fail url=${maskProxyUrl(url)} error=${String(entry.error).slice(0, 120)}`
      );
    }
  }

  saveCanaryState();
  return true;
}

async function runCanaryCycle(trigger = "interval") {
  if (!CANARY_ENABLED_DEFAULT || _canaryRunning) return;
  const state = loadProxyState();
  if (state.mode === "off") return;

  const cstate = loadCanaryState();
  if (accountCooldownRemainingMs() > 0) {
    cstate.last_cycle_at = Date.now();
    cstate.last_trigger = trigger;
    cstate.skipped_reason = "account_cooldown";
    cstate.checked_count = 0;
    cstate.ok_count = 0;
    cstate.fail_count = 0;
    saveCanaryState();
    console.log("[canary] skipped: account-level quota cooldown active");
    return;
  }

  const force = trigger === "manual";
  const urls = (Array.isArray(state.verified_proxies) ? state.verified_proxies : [])
    .map((p) => p && p.url)
    .filter((u) => typeof u === "string" && u)
    .filter((u) => force || (isEgressHealthy(u) && !isCanaryQuarantined(u)));

  if (!urls.length) {
    cstate.last_cycle_at = Date.now();
    cstate.last_trigger = trigger;
    cstate.skipped_reason = "no_eligible_proxies";
    cstate.checked_count = 0;
    cstate.ok_count = 0;
    cstate.fail_count = 0;
    saveCanaryState();
    return;
  }

  _canaryRunning = true;
  const started = Date.now();
  let ok = 0;
  let fail = 0;
  let idx = 0;
  try {
    const workers = Array.from(
      { length: Math.min(CANARY_CONCURRENCY, urls.length) },
      async () => {
        while (idx < urls.length) {
          const url = urls[idx++];
          try {
            const result = await runCanaryForProxy(url, force);
            if (result === true) ok += 1;
            else if (result === false) fail += 1;
          } catch {
            fail += 1;
          }
        }
      }
    );
    await Promise.all(workers);
  } finally {
    _canaryRunning = false;
  }

  const finalState = loadCanaryState();
  finalState.last_cycle_at = Date.now();
  finalState.last_trigger = trigger;
  finalState.skipped_reason = null;
  finalState.checked_count = urls.length;
  finalState.ok_count = ok;
  finalState.fail_count = fail;
  finalState.interval_ms = CANARY_INTERVAL_MS;
  finalState.elapsed_ms = Date.now() - started;
  saveCanaryState();
  console.log(
    `[canary] cycle trigger=${trigger} checked=${urls.length} ok=${ok} fail=${fail} elapsed=${Date.now() - started}ms`
  );
}

function startCanaryScheduler() {
  if (!CANARY_ENABLED_DEFAULT) return;
  // First scheduled cycle after one full interval, not immediately on every
  // forwarder restart: the web-api L1 verifier already gates admission, and an
  // immediate POST canary on every restart would needlessly burn quota. The
  // dashboard can trigger an immediate cycle via /settings/proxies/canary.
  setInterval(() => {
    runCanaryCycle("interval").catch(() => {});
  }, CANARY_INTERVAL_MS);
  setInterval(() => {
    try {
      if (fs.existsSync(CANARY_SENTINEL_PATH)) {
        fs.unlinkSync(CANARY_SENTINEL_PATH);
        runCanaryCycle("manual").catch(() => {});
      }
    } catch {
      // ignore
    }
  }, 5000);
}

/** Atomically publish in-memory cooldown state for the web-api/dashboard. */
function persistRuntimeState() {
  const payload = {
    updated_at: Date.now(),
    cooldowns: Object.fromEntries(_cooldownUntil),
    transport_fails: Object.fromEntries(_transportFails),
    account_cooldown_until: _accountCooldownUntil,
  };
  try {
    const tmp = `${RUNTIME_STATE_PATH}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(payload));
    try {
      fs.chmodSync(tmp, 0o600);
    } catch {
      // best-effort
    }
    fs.renameSync(tmp, RUNTIME_STATE_PATH);
  } catch {
    // Best-effort: a missing/unwritable state file must never block egress.
  }
}

function scheduleRuntimePersist() {
  if (_runtimePersistTimer) return;
  _runtimePersistTimer = setTimeout(() => {
    _runtimePersistTimer = null;
    persistRuntimeState();
  }, RUNTIME_PERSIST_DEBOUNCE_MS);
}

function loadProxyState() {
  const now = Date.now();
  if (_proxyStateCache.data && now - _proxyStateCache.loadedAt < PROXY_STATE_TTL_MS) {
    return _proxyStateCache.data;
  }
  // Safe default: mode=direct_first with an empty verified pool -> the
  // ladder collapses to [null] (direct only), i.e. IDENTICAL to this
  // forwarder's pre-2026-11-20 behaviour when the proxy feature has never
  // been touched (no proxy_settings.json written yet).
  let data = { mode: "direct_first", verified_proxies: [] };
  try {
    const raw = fs.readFileSync(PROXY_SETTINGS_PATH, "utf8");
    const parsed = JSON.parse(raw);
    if (parsed && typeof parsed === "object") data = parsed;
  } catch {
    // Missing/unreadable/corrupt -> fall through to the safe default above.
  }
  _proxyStateCache = { data, loadedAt: now };
  return data;
}

/** Returns an ordered array of egress legs for this request: `null` = direct,
 * a string = an HTTP CONNECT proxy URL to pass as Bun's `fetch(url, {proxy})`.
 * When sticky is enabled for a campaign, its chosen proxy is placed first. */
function buildEgressLadder(stickyKey = "") {
  const state = loadProxyState();
  const mode = ["off", "direct_first", "proxy_chain"].includes(state.mode)
    ? state.mode
    : "direct_first";
  // A1: quarantine/canary-score aware ordering (tier -> score -> TTFB).
  const healthyProxies = orderedHealthyProxies(state);
  const stickyProxy = getStickyProxy(stickyKey, healthyProxies);

  let ladder;
  if (mode === "off") {
    ladder = [null];
  } else if (stickyProxy) {
    const rest = healthyProxies.filter((u) => u !== stickyProxy);
    if (mode === "proxy_chain") {
      ladder = [stickyProxy, ...rest, null];
    } else {
      // direct_first: keep the campaign on its chosen exit, but keep DIRECT
      // as the next fallback while it is healthy.
      ladder = isEgressHealthy("DIRECT")
        ? [stickyProxy, null, ...rest]
        : [stickyProxy, ...rest, null];
    }
  } else if (mode === "proxy_chain") {
    ladder = healthyProxies.length ? [...healthyProxies, null] : [null];
  } else {
    // direct_first: prefer DIRECT while it's healthy; once DIRECT is on
    // cooldown (hit 429), escalate through the verified proxies first.
    ladder = isEgressHealthy("DIRECT") ? [null, ...healthyProxies] : [...healthyProxies, null];
  }

  // Plane A provider isolation: a static HTTP_PROXY/HTTPS_PROXY in the
  // container environment would also route non-Zen providers through this
  // pool. Only honour it as a final fallback when explicitly opted in.
  const envProxy =
    process.env.BATITONG_ALLOW_STATIC_PROXY === "1" ? currentProxy() : undefined;
  if (envProxy && !ladder.includes(envProxy)) ladder.push(envProxy);

  // De-duplicate while preserving order (sticky/direct/rest may overlap).
  ladder = [...new Set(ladder)];
  if (!ladder.length) return [null];
  if (ladder.length <= MAX_EGRESS_ATTEMPTS) return ladder;

  // Bound the ladder, but NEVER let a long verified-proxy list silently push
  // the direct fallback (`null`) past the cap -- guarantee it as the final
  // attempt whenever it exists anywhere in the uncapped ladder.
  const capped = ladder.slice(0, MAX_EGRESS_ATTEMPTS);
  if (!capped.includes(null) && ladder.includes(null)) {
    capped[capped.length - 1] = null;
  }
  return capped;
}

async function alreadyRunning() {
  if (!fs.existsSync(PID_FILE)) return false;
  try {
    const pid = parseInt(fs.readFileSync(PID_FILE, "utf8").trim(), 10);
    if (!pid || Number.isNaN(pid)) return false;
    process.kill(pid, 0); // throws if dead
    const probe = await fetch(`http://${LISTEN_HOST}:${LISTEN_PORT}/__zen_forwarder_health`, {
      signal: AbortSignal.timeout(500),
    }).catch(() => null);
    return probe !== null;
  } catch {
    return false;
  }
}

async function main() {
  if (await alreadyRunning()) {
    console.log(`[zen-gateway-forwarder] already running (pid file ${PID_FILE}) -- exiting`);
    return;
  }
  const staticProxy = currentProxy();
  if (staticProxy && process.env.BATITONG_ALLOW_STATIC_PROXY !== "1") {
    console.log(
      "[zen-gateway-forwarder] static HTTP(S)_PROXY detected but ignored " +
        "(Plane A provider isolation; set BATITONG_ALLOW_STATIC_PROXY=1 to opt in)"
    );
  }
  fs.writeFileSync(PID_FILE, String(process.pid));
  pruneVault();
  // Restore still-fresh canary quarantine, then publish runtime state so the
  // dashboard reflects it immediately after a restart.
  applyCanaryQuarantine();
  persistRuntimeState();

  Bun.serve({
    hostname: LISTEN_HOST,
    port: LISTEN_PORT,
    idleTimeout: 255,
    async fetch(req) {
      const url = new URL(req.url);
      if (url.pathname === "/__zen_forwarder_health") {
        return new Response("ok", { status: 200 });
      }

      const hasBody = req.method !== "GET" && req.method !== "HEAD";
      const bodyBuf = hasBody ? Buffer.from(await req.arrayBuffer()) : undefined;

      let patchedBody = bodyBuf;
      if (bodyBuf && bodyBuf.length) {
        try {
          const parsed = JSON.parse(bodyBuf.toString("utf8"));
          // Bug #2: strip the stray top-level `id` field (the agent name)
          // that the backend's strict schema validator rejects.
          if (parsed && typeof parsed === "object" && Object.prototype.hasOwnProperty.call(parsed, "id")) {
            delete parsed.id;
            patchedBody = Buffer.from(JSON.stringify(parsed));
          }
        } catch {
          // Not JSON (unexpected for this API) -- forward unchanged.
        }
      }

      // Provider-bound redaction: the dashboard keeps raw evidence, but the
      // LLM provider only receives opaque tokens. The MCP middleware restores
      // raw values before tool execution.
      let providerBody = patchedBody;
      if (patchedBody && patchedBody.length) {
        try {
          const redacted = redactJsonRequest(patchedBody.toString("utf8"));
          if (redacted.count > 0) {
            providerBody = Buffer.from(redacted.text);
            console.log(
              `[redactor] zen ${url.pathname} redactions=${redacted.count}`
            );
          }
        } catch (err) {
          if (process.env.BATITONG_REDACT_FAIL_OPEN !== "1") {
            return errorResponse(
              500,
              "RedactionError",
              `refusing to send unredacted provider body: ${String(err).slice(0, 120)}`
            );
          }
          console.log(
            `[redactor] zen fail-open: ${String(err).slice(0, 120)}`
          );
        }
      }

      const targetUrl = `${UPSTREAM}${url.pathname}${url.search}`;
      const stickyKey = stickyKeyFrom(req);
      const ladder = buildEgressLadder(stickyKey);
      const noUsableProxyEgress = ladder.length === 1 && ladder[0] === null;
      const deadline = Date.now() + REQUEST_DEADLINE_MS;
      noteRequest();

      // A2: all exits returned 429 recently -> likely account-level quota.
      // Stop hammering the pool and surface the wait instead.
      const accountWaitMs = accountCooldownRemainingMs();
      if (accountWaitMs > 0) {
        if (Date.now() - _lastAccountLogAt > 30000) {
          _lastAccountLogAt = Date.now();
          console.log(
            `[zen-gateway-forwarder] ${url.pathname} account-quota cooldown active (${Math.ceil(accountWaitMs / 1000)}s)`
          );
        }
        return errorResponse(
          429,
          "AccountQuotaError",
          `account-level quota exhausted; retry after ${Math.ceil(accountWaitMs / 1000)}s`,
          { retry_after_s: Math.ceil(accountWaitMs / 1000) }
        );
      }

      let attempted = 0;
      let allAttempts429 = true;
      let maxRetryAfterMs = 0;

      for (let attempt = 0; attempt < ladder.length; attempt++) {
        if (Date.now() >= deadline) {
          requestProxyRefresh();
          noteAccountNonQuota();
          return errorResponse(
            504,
            "EgressDeadlineError",
            `egress deadline (${REQUEST_DEADLINE_MS}ms) exceeded after ${attempted} attempt(s)`
          );
        }
        if (attempt > 0) {
          if (!canRetry()) {
            // Preserve quota semantics: if every attempt so far was a 429,
            // report account/quota exhaustion rather than a generic 503.
            if (allAttempts429) {
              noteAccountExhausted(attempted >= 2 || noUsableProxyEgress, maxRetryAfterMs);
              const waitMs = accountCooldownRemainingMs();
              console.log(
                `[zen-gateway-forwarder] ${url.pathname} retry-budget-exhausted after 429 ` +
                  `(${_budgetRetries}/${_budgetRequests}); account_wait=${Math.ceil(waitMs / 1000)}s`
              );
              return errorResponse(
                429,
                waitMs > 0 ? "AccountQuotaError" : "FreeUsageLimitError",
                `retry budget exhausted after ${attempted} 429 response(s)`,
                waitMs > 0 ? { retry_after_s: Math.ceil(waitMs / 1000) } : {}
              );
            }
            noteAccountNonQuota();
            console.log(
              `[zen-gateway-forwarder] ${url.pathname} retry-budget-exhausted ` +
                `(${_budgetRetries}/${_budgetRequests} in ${RETRY_BUDGET_WINDOW_MS}ms)`
            );
            return errorResponse(
              503,
              "RetryBudgetExceeded",
              `retry budget exhausted (${_budgetRetries}/${_budgetRequests} in ${RETRY_BUDGET_WINDOW_MS}ms)`,
              { retry_after_s: Math.ceil(RETRY_BUDGET_WINDOW_MS / 1000) }
            );
          }
          noteRetry();
        }
        attempted += 1;
        const attemptTimeoutMs = Math.min(
          HEADERS_TIMEOUT_MS,
          Math.max(1000, deadline - Date.now())
        );
        const egress = ladder[attempt];
        const egressKey = egress === null ? "DIRECT" : egress;
        const hdrs = new Headers();
        for (const [k, v] of req.headers.entries()) {
          if (!HOP_BY_HOP.has(k.toLowerCase())) hdrs.set(k, v);
        }
        // Bug #1: rotate to a fresh, validly-shaped upstream session id on
        // every hop so the gateway's per-session burst quota never carries
        // leftover uncached-token debt from the previous step.
        if (hdrs.has("x-opencode-session")) {
          const sid = genUpstreamSessionId();
          hdrs.set("x-opencode-session", sid);
          if (hdrs.has("x-opencode-session-id")) hdrs.set("x-opencode-session-id", sid);
        }

        const init = {
          method: req.method,
          headers: hdrs,
          body: providerBody ? providerBody.slice(0) : undefined,
        };
        // Direct must mean direct: ignore any inherited HTTP(S)_PROXY env var.
        init.proxy = egress ? egress : false;

        const isLastAttempt = attempt === ladder.length - 1;
        const headersAbort = new AbortController();
        const headersTimer = setTimeout(
          () => headersAbort.abort(),
          attemptTimeoutMs
        );
        init.signal = headersAbort.signal;
        let res;
        try {
          res = await fetch(targetUrl, init);
        } catch (err) {
          const timedOut = headersAbort.signal.aborted;
          console.log(
            `[zen-gateway-forwarder] ${url.pathname} attempt=${attempt} egress=${maskProxyUrl(egressKey)} ` +
              (timedOut
                ? `headers-timeout=${attemptTimeoutMs}ms`
                : `transport-error=${String(err).slice(0, 160)}`)
          );
          allAttempts429 = false;
          noteAccountNonQuota();
          clearSticky(stickyKey);
          markEgressTransportFailure(egressKey);
          if (isLastAttempt) {
            requestProxyRefresh();
            return errorResponse(502, "ForwarderError", String(err));
          }
          await new Promise((r) => setTimeout(r, RETRY_BASE_MS * (attempt + 1)));
          continue;
        } finally {
          clearTimeout(headersTimer);
        }

        console.log(
          `[zen-gateway-forwarder] ${url.pathname} attempt=${attempt} egress=${maskProxyUrl(egressKey)} -> HTTP ${res.status}`
        );

        if (res.status !== 429) {
          allAttempts429 = false;
          noteAccountNonQuota();
          // 407/408/425/502/503/504 are proxy/gateway failures: try the next
          // egress within the bounded ladder. Other statuses (400/401/403/...)
          // are upstream decisions that a different IP cannot fix — return
          // them unchanged.
          if ([407, 408, 425, 502, 503, 504].includes(res.status)) {
            clearSticky(stickyKey);
            markEgressTransportFailure(egressKey);
            if (isLastAttempt) {
              requestProxyRefresh();
              return res;
            }
            await res.text().catch(() => {});
            await new Promise((r) => setTimeout(r, RETRY_BASE_MS * (attempt + 1)));
            continue;
          }
          markEgressSuccess(egressKey);
          noteAccountSuccess();
          rememberSticky(stickyKey, egress);
          const outHdrs = new Headers();
          for (const [k, v] of res.headers.entries()) {
            if (!["content-encoding", "content-length", "transfer-encoding", "connection"].includes(k.toLowerCase())) {
              outHdrs.set(k, v);
            }
          }
          return new Response(res.body, { status: res.status, headers: outHdrs });
        }

        // 429: honour Retry-After when present; otherwise one-hour quota
        // cooldown. Move to the next ladder entry.
        const ra = retryAfterMs(res);
        maxRetryAfterMs = Math.max(maxRetryAfterMs, ra);
        clearSticky(stickyKey);
        markEgressQuotaLimited(egressKey, maxRetryAfterMs || QUOTA_COOLDOWN_MS);
        await res.text().catch(() => {});
        if (isLastAttempt) {
          requestProxyRefresh();
          if (allAttempts429) {
            noteAccountExhausted(attempted >= 2 || noUsableProxyEgress, maxRetryAfterMs);
            const waitMs = accountCooldownRemainingMs();
            if (waitMs > 0) {
              return errorResponse(
                429,
                "AccountQuotaError",
                `all ${attempted} attempted egress(es) returned 429; account-level quota likely exhausted`,
                { retry_after_s: Math.ceil(waitMs / 1000) }
              );
            }
          }
          return errorResponse(
            429,
            "FreeUsageLimitError",
            "Free usage limit reached on every available egress (direct + verified proxies). " +
              "Open Settings -> Proxy Chain and Refresh to verify fresh exits, or wait for the quota cooldown.",
            maxRetryAfterMs
              ? { retry_after_s: Math.ceil(maxRetryAfterMs / 1000) }
              : {}
          );
        }
        await new Promise((r) => setTimeout(r, RETRY_BASE_MS * (attempt + 1)));
      }

      // Defensive: the loop normally returns from one of the branches above.
      noteAccountNonQuota();
      return errorResponse(503, "EgressExhausted", "no egress attempt completed");
    },
  });

  startCanaryScheduler();

  console.log(
    `[zen-gateway-forwarder] listening on http://${LISTEN_HOST}:${LISTEN_PORT} -> ${UPSTREAM} (pid ${process.pid})`
  );
}

main();

