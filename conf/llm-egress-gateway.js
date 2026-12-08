#!/usr/bin/env bun
/**
 * Loopback LLM egress redaction gateway for non-Zen providers.
 *
 * Zen (`opencode/*`) keeps its dedicated Session-Rotation Forwarder at :18885
 * and applies the same redactor in that path. This gateway covers GUI-added
 * OpenAI-compatible providers (DeepSeek, OpenRouter, etc.) by exposing
 *   http://127.0.0.1:18888/p/<provider>/<path>
 * and forwarding to the provider's real base URL after redacting the request
 * body. Raw values are stored in the shared loopback vault; the MCP server
 * detokenizes tool arguments so tools keep working with real values.
 *
 * Security:
 *   - 127.0.0.1 only.
 *   - request body is redacted before TLS egress; provider API keys stay in
 *     headers (never in the body) and are forwarded unchanged.
 *   - no raw secret is logged.
 *   - provider upstream mapping is read from a 0600 file written by
 *     apply-settings.sh.
 */
import fs from "fs";
import { redactJsonRequest, pruneVault } from "./redactor.js";

const LISTEN_HOST = "127.0.0.1";
const LISTEN_PORT = Number(process.env.BATITONG_LLM_GATEWAY_PORT || 18888);
const PID_FILE = "/var/run/opencode-llm-gateway.pid";
const CONFIG_PATH =
  process.env.BATITONG_LLM_GATEWAY_CONFIG ||
  "/opt/batitong/mcp/server/data/llm_egress_providers.json";
const HEADERS_TIMEOUT_MS = Math.max(
  5000,
  Number(process.env.BATITONG_LLM_GATEWAY_HEADERS_TIMEOUT_MS || 120000)
);
const REQUEST_DEADLINE_MS = Math.max(
  15000,
  Number(process.env.BATITONG_LLM_GATEWAY_DEADLINE_MS || 300000)
);
const FAIL_OPEN = process.env.BATITONG_REDACT_FAIL_OPEN === "1";

const HOP_BY_HOP = new Set([
  "host",
  "connection",
  "keep-alive",
  "proxy-connection",
  "transfer-encoding",
  "upgrade",
  "content-length",
]);

let _cache = { mtimeMs: 0, map: {} };

function loadProviders() {
  try {
    const st = fs.statSync(CONFIG_PATH);
    if (st.mtimeMs === _cache.mtimeMs) return _cache.map;
    const parsed = JSON.parse(fs.readFileSync(CONFIG_PATH, "utf8"));
    const map = {};
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
      for (const [k, v] of Object.entries(parsed)) {
        if (typeof v === "string" && /^https?:\/\//i.test(v)) map[k] = v;
      }
    }
    _cache = { mtimeMs: st.mtimeMs, map };
    return map;
  } catch {
    return _cache.map || {};
  }
}

function maskUrl(url) {
  if (typeof url !== "string" || !url.includes("@")) return url;
  const schemeEnd = url.indexOf("://");
  const scheme = schemeEnd >= 0 ? url.slice(0, schemeEnd + 3) : "";
  const rest = schemeEnd >= 0 ? url.slice(schemeEnd + 3) : url;
  const at = rest.lastIndexOf("@");
  return at > 0 ? `${scheme}***@${rest.slice(at + 1)}` : url;
}

async function alreadyRunning() {
  if (!fs.existsSync(PID_FILE)) return false;
  try {
    const pid = parseInt(fs.readFileSync(PID_FILE, "utf8").trim(), 10);
    if (!pid || Number.isNaN(pid)) return false;
    process.kill(pid, 0);
    const probe = await fetch(
      `http://${LISTEN_HOST}:${LISTEN_PORT}/__health`,
      { signal: AbortSignal.timeout(500) }
    ).catch(() => null);
    return probe !== null;
  } catch {
    return false;
  }
}

function jsonError(status, type, message) {
  return new Response(
    JSON.stringify({ type: "error", error: { type, message } }),
    { status, headers: { "Content-Type": "application/json" } }
  );
}

async function main() {
  if (await alreadyRunning()) {
    console.log("[llm-gateway] already running -- exiting");
    return;
  }
  fs.writeFileSync(PID_FILE, String(process.pid));
  pruneVault();
  const initial = loadProviders();
  console.log(
    `[llm-gateway] listening on http://${LISTEN_HOST}:${LISTEN_PORT} ` +
      `providers=${Object.keys(initial).join(",") || "none"}`
  );

  Bun.serve({
    hostname: LISTEN_HOST,
    port: LISTEN_PORT,
    idleTimeout: 255,
    async fetch(req) {
      const url = new URL(req.url);
      if (url.pathname === "/__health") {
        const map = loadProviders();
        return Response.json({
          ok: true,
          providers: Object.keys(map),
          vault: process.env.BATITONG_REDACTION_VAULT || "default",
        });
      }

      const m = url.pathname.match(/^\/p\/([^/]+)(\/.*)?$/);
      if (!m) return jsonError(404, "GatewayPathError", "use /p/<provider>/<path>");
      const provider = decodeURIComponent(m[1]);
      const rest = m[2] || "/";
      const map = loadProviders();
      const upstream = map[provider];
      if (!upstream) {
        return jsonError(
          404,
          "UnknownProvider",
          `provider '${provider}' has no upstream mapping`
        );
      }
      const target =
        upstream.replace(/\/+$/, "") + (rest.startsWith("/") ? rest : `/${rest}`) +
        (url.search || "");

      const hasBody = req.method !== "GET" && req.method !== "HEAD";
      const rawBody = hasBody ? Buffer.from(await req.arrayBuffer()) : undefined;
      let body = rawBody;
      let redactedCount = 0;
      if (rawBody && rawBody.length) {
        const ct = String(req.headers.get("content-type") || "");
        const looksJson =
          ct.includes("json") ||
          rawBody.subarray(0, 32).toString("utf8").trim().startsWith("{");
        if (looksJson) {
          try {
            const result = redactJsonRequest(rawBody.toString("utf8"));
            body = Buffer.from(result.text);
            redactedCount = result.count;
          } catch (err) {
            if (!FAIL_OPEN) {
              return jsonError(
                500,
                "RedactionError",
                `refusing to send unredacted provider body: ${String(err).slice(0, 120)}`
              );
            }
            console.log(
              `[llm-gateway] redaction failed, fail-open provider=${provider} error=${String(err).slice(0, 120)}`
            );
          }
        }
      }

      const headers = new Headers();
      for (const [k, v] of req.headers.entries()) {
        if (!HOP_BY_HOP.has(k.toLowerCase())) headers.set(k, v);
      }
      const controller = new AbortController();
      const deadline = Date.now() + REQUEST_DEADLINE_MS;
      const headersTimer = setTimeout(
        () => controller.abort(),
        Math.min(HEADERS_TIMEOUT_MS, Math.max(1000, deadline - Date.now()))
      );
      let res;
      const t0 = Date.now();
      try {
        res = await fetch(target, {
          method: req.method,
          headers,
          body: body && body.length ? body : undefined,
          signal: controller.signal,
          // Never inherit a global HTTP(S)_PROXY in the opencode container.
          proxy: false,
        });
      } catch (err) {
        const timedOut = controller.signal.aborted;
        console.log(
          `[llm-gateway] provider=${provider} path=${rest} ` +
            (timedOut ? "headers-timeout" : `transport-error=${String(err).slice(0, 120)}`)
        );
        return jsonError(
          timedOut ? 504 : 502,
          timedOut ? "GatewayTimeout" : "GatewayTransportError",
          String(err).slice(0, 200)
        );
      } finally {
        clearTimeout(headersTimer);
      }

      console.log(
        `[llm-gateway] provider=${provider} path=${rest} ` +
          `redacted=${redactedCount} -> HTTP ${res.status} (${Date.now() - t0}ms)`
      );

      const out = new Headers();
      for (const [k, v] of res.headers.entries()) {
        if (
          !["content-encoding", "content-length", "transfer-encoding", "connection"].includes(
            k.toLowerCase()
          )
        ) {
          out.set(k, v);
        }
      }
      return new Response(res.body, { status: res.status, headers: out });
    },
  });
}

main().catch((err) => {
  console.error(`[llm-gateway] fatal: ${String(err)}`);
  process.exit(1);
});
