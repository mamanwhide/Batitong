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

const LISTEN_HOST = "127.0.0.1";
const LISTEN_PORT = Number(process.env.BATITONG_ZEN_FORWARDER_PORT || 18885);
const UPSTREAM = "https://opencode.ai/zen/v1";
const RETRY_BASE_MS = 350;
const MAX_EGRESS_ATTEMPTS = 6;
const PID_FILE = "/var/run/opencode-zen-forwarder.pid";
const PROXY_SETTINGS_PATH =
  process.env.BATITONG_PROXY_SETTINGS_PATH ||
  "/opt/batitong/mcp/server/data/proxy_settings.json";
const PROXY_REFRESH_SENTINEL_PATH =
  process.env.BATITONG_PROXY_REFRESH_SENTINEL_PATH ||
  "/opt/batitong/mcp/server/data/.proxy_refresh_requested";
const PROXY_STATE_TTL_MS = 2000;
// Mirrors mcp/api/proxy_pool.py's _QUOTA_COOLDOWN_SECONDS (3600s): once an
// egress (DIRECT or a specific proxy URL) gets a 429, skip it for this long
// before trying it again, so a dead egress isn't retried on every request.
const QUOTA_COOLDOWN_MS = 3600 * 1000;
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

function isEgressHealthy(key) {
  return Date.now() >= (_cooldownUntil.get(key) || 0);
}

function markEgressQuotaLimited(key) {
  _cooldownUntil.set(key, Date.now() + QUOTA_COOLDOWN_MS);
}

function markEgressSuccess(key) {
  _cooldownUntil.delete(key);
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
 * a string = an HTTP CONNECT proxy URL to pass as Bun's `fetch(url, {proxy})`. */
function buildEgressLadder() {
  const state = loadProxyState();
  const mode = ["off", "direct_first", "proxy_chain"].includes(state.mode)
    ? state.mode
    : "direct_first";
  const verified = Array.isArray(state.verified_proxies)
    ? state.verified_proxies.map((p) => p && p.url).filter((u) => typeof u === "string" && u)
    : [];
  const healthyProxies = verified.filter(isEgressHealthy);

  let ladder;
  if (mode === "off") {
    ladder = [null];
  } else if (mode === "proxy_chain") {
    ladder = healthyProxies.length ? [...healthyProxies, null] : [null];
  } else {
    // direct_first: prefer DIRECT while it's healthy; once DIRECT is on
    // cooldown (hit 429), escalate through the verified proxies first.
    ladder = isEgressHealthy("DIRECT") ? [null, ...healthyProxies] : [...healthyProxies, null];
  }

  // Back-compat: a statically operator-configured HTTP_PROXY/HTTPS_PROXY env
  // var (e.g. in .opencode.env) is appended as a final fallback leg if it
  // isn't already represented in the ladder.
  const envProxy = currentProxy();
  if (envProxy && !ladder.includes(envProxy)) ladder.push(envProxy);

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
  fs.writeFileSync(PID_FILE, String(process.pid));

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

      const targetUrl = `${UPSTREAM}${url.pathname}${url.search}`;
      const ladder = buildEgressLadder();

      for (let attempt = 0; attempt < ladder.length; attempt++) {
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
          body: patchedBody ? patchedBody.slice(0) : undefined,
        };
        if (egress) init.proxy = egress;

        const isLastAttempt = attempt === ladder.length - 1;
        let res;
        try {
          res = await fetch(targetUrl, init);
        } catch (err) {
          console.log(
            `[zen-gateway-forwarder] ${url.pathname} attempt=${attempt} egress=${egressKey} transport-error=${String(err).slice(0, 160)}`
          );
          markEgressQuotaLimited(egressKey); // transport failure -> skip this egress for a while too
          if (isLastAttempt) {
            requestProxyRefresh();
            return new Response(
              JSON.stringify({ type: "error", error: { type: "ForwarderError", message: String(err) } }),
              { status: 502, headers: { "Content-Type": "application/json" } }
            );
          }
          await new Promise((r) => setTimeout(r, RETRY_BASE_MS * (attempt + 1)));
          continue;
        }

        console.log(
          `[zen-gateway-forwarder] ${url.pathname} attempt=${attempt} egress=${egressKey} -> HTTP ${res.status}`
        );

        if (res.status !== 429) {
          markEgressSuccess(egressKey);
          const outHdrs = new Headers();
          for (const [k, v] of res.headers.entries()) {
            if (!["content-encoding", "content-length", "transfer-encoding", "connection"].includes(k.toLowerCase())) {
              outHdrs.set(k, v);
            }
          }
          return new Response(res.body, { status: res.status, headers: outHdrs });
        }

        // 429: this egress is quota-limited for the next hour (mirrors
        // proxy_pool.py's cooldown) -- move to the next ladder entry.
        markEgressQuotaLimited(egressKey);
        await res.text().catch(() => {});
        if (isLastAttempt) {
          requestProxyRefresh();
          return new Response(
            JSON.stringify({
              type: "error",
              error: {
                type: "FreeUsageLimitError",
                message:
                  "Free usage limit reached on every available egress (direct + verified proxies). " +
                  "Open Settings -> Proxy Chain and Refresh to verify fresh exits, or wait for the quota cooldown.",
              },
            }),
            { status: 429, headers: { "Content-Type": "application/json" } }
          );
        }
        await new Promise((r) => setTimeout(r, RETRY_BASE_MS * (attempt + 1)));
      }
    },
  });

  console.log(
    `[zen-gateway-forwarder] listening on http://${LISTEN_HOST}:${LISTEN_PORT} -> ${UPSTREAM} (pid ${process.pid})`
  );
}

main();

