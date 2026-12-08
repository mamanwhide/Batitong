/**
 * Batitong Blackboard Dispatch Gate (Phase 2B) — OPTIONAL / EXPERIMENTAL.
 *
 * WARNING: do NOT mount this file into ~/.config/opencode/plugin/ on OpenCode
 * 1.18.35. That version's external-plugin loader makes `opencode models`,
 * `opencode mcp list`, and `opencode debug` hang (even a 0-byte plugin file
 * reproduces it). The gate is kept in-tree for a future OpenCode release and is
 * unit-tested, but it is NOT auto-loaded by the shipped compose stack. The
 * blackboard remains advisory + lease-enforced at the MCP tool layer; see
 * docs/blackboard.md.
 *
 * When a compatible OpenCode version is available, this plugin enforces the
 * blackboard intent lease at the ONE place every specialist dispatch passes
 * through: the built-in `task` tool.
 *
 * Modes:
 *   - default (managed-only): a `task` call that carries CAMPAIGN_ID/INTENT_ID/
 *     OWNER/GENERATION must match an active blackboard lease. Legacy/unmanaged
 *     task calls (no tokens) are allowed.
 *   - strict (`BATITONG_BLACKBOARD_STRICT=1`): every non-advisory specialist
 *     `task` call MUST carry a valid lease.
 *   - disable (`BATITONG_BLACKBOARD_ENFORCE=0`): the plugin is a no-op.
 *
 * Advisory/verification agents (planner, verifier, tester, oracle, curator,
 * general, explore) are not gated: they do not execute offensive work.
 *
 * This plugin never calls the provider, never reads secrets, and never writes
 * campaign/finding data. It reads the blackboard JSON (written by the MCP
 * server) and writes only a small dispatch marker + audit line under the
 * blackboard directory (0600/0700).
 */

import fs from "node:fs";
import path from "node:path";

const DEFAULT_DIR = "/opt/batitong/mcp/server/data/blackboard";
const ADVISORY = new Set([
  "planner", "verifier", "tester", "oracle", "curator", "general", "explore",
]);
const ID_RE = /^[A-Za-z0-9][A-Za-z0-9_.:-]{0,119}$/;

function envDir() {
  return process.env.BATITONG_BLACKBOARD_DIR || DEFAULT_DIR;
}

function enforceEnabled() {
  return process.env.BATITONG_BLACKBOARD_ENFORCE !== "0";
}

function strictEnabled() {
  return process.env.BATITONG_BLACKBOARD_STRICT === "1";
}

function markerTtlMs() {
  const raw = Number(process.env.BATITONG_BLACKBOARD_DISPATCH_TTL_S || 7200);
  return Math.max(300, Math.min(24 * 3600, Number.isFinite(raw) ? raw : 7200)) * 1000;
}

function token(prompt, key) {
  if (typeof prompt !== "string" || !prompt) return "";
  const re = new RegExp(`\\b${key}\\s*[=:]\\s*["']?([A-Za-z0-9_.:\\-]+)`, "i");
  const match = prompt.match(re);
  return match ? match[1].trim() : "";
}

function parseTokens(prompt) {
  return {
    campaignId: token(prompt, "CAMPAIGN_ID"),
    intentId: token(prompt, "INTENT_ID"),
    owner: token(prompt, "OWNER"),
    generation: token(prompt, "GENERATION"),
  };
}

function taskArgs(output) {
  const args = (output && output.args) || {};
  const subagent = String(
    args.subagent_type || args.subagentType || args.agent || args.name || "",
  ).trim().toLowerCase();
  const prompt = String(
    args.prompt || args.message || args.command || args.description || "",
  );
  return { args, subagent, prompt };
}

function safeReadJson(file) {
  try {
    return JSON.parse(fs.readFileSync(file, "utf8"));
  } catch {
    return null;
  }
}

function ensureDir(dir) {
  try {
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    try { fs.chmodSync(dir, 0o700); } catch {}
  } catch {}
}

function audit(campaignId, entry) {
  if (!ID_RE.test(campaignId || "")) return;
  const dir = envDir();
  ensureDir(dir);
  try {
    const file = path.join(dir, `${campaignId}.dispatch.jsonl`);
    fs.appendFileSync(file, JSON.stringify({ ts: new Date().toISOString(), ...entry }) + "\n", {
      mode: 0o600,
    });
    try { fs.chmodSync(file, 0o600); } catch {}
  } catch {}
}

function deny(campaignId, reason, details) {
  audit(campaignId, { decision: "deny", reason, ...details });
  throw new Error(`BLACKBOARD_GATE: ${reason}`);
}

function validateLease(campaignId, intentId, owner, generation, subagent) {
  if (!ID_RE.test(campaignId)) throw new Error("invalid CAMPAIGN_ID");
  if (!ID_RE.test(intentId)) throw new Error("invalid INTENT_ID");
  if (!owner) throw new Error("missing OWNER");
  const gen = Number.parseInt(generation, 10);
  if (!Number.isFinite(gen) || gen < 1) throw new Error("invalid GENERATION");

  const dir = envDir();
  const state = safeReadJson(path.join(dir, `${campaignId}.json`));
  if (!state || !Array.isArray(state.intents)) {
    throw new Error(`blackboard for ${campaignId} is not initialized; seed/claim an intent first`);
  }
  const intent = state.intents.find((item) => item && item.id === intentId);
  if (!intent) throw new Error(`intent ${intentId} not found in ${campaignId}`);

  const status = String(intent.status || "");
  if (status !== "claimed" && status !== "running") {
    throw new Error(`intent ${intentId} is '${status || "unknown"}', not claimed/running`);
  }
  const lease = intent.lease || {};
  if (String(lease.owner || "") !== owner) {
    throw new Error(`intent ${intentId} is leased to '${lease.owner || "nobody"}', not '${owner}'`);
  }
  if (Number.parseInt(lease.generation, 10) !== gen) {
    throw new Error(`stale GENERATION for ${intentId} (current ${lease.generation || 0})`);
  }
  const expires = Date.parse(String(lease.expires_at || ""));
  if (!Number.isFinite(expires) || expires <= Date.now()) {
    throw new Error(`lease for ${intentId} expired; reclaim the intent`);
  }
  const wanted = String(intent.specialist || "").trim().toLowerCase();
  if (wanted && subagent && wanted !== subagent) {
    throw new Error(`intent ${intentId} targets specialist '${wanted}', not '${subagent}'`);
  }
  return intent;
}

function dispatchMarker(intentId) {
  const dir = path.join(envDir(), ".dispatch");
  ensureDir(dir);
  return path.join(dir, `${intentId}.lock`);
}

function acquireMarker(intentId, meta) {
  const marker = dispatchMarker(intentId);
  try {
    fs.writeFileSync(marker, JSON.stringify(meta), { flag: "wx", mode: 0o600 });
    try { fs.chmodSync(marker, 0o600); } catch {}
    return marker;
  } catch (err) {
    if (err && err.code === "EEXIST") {
      try {
        const age = Date.now() - fs.statSync(marker).mtimeMs;
        if (age > markerTtlMs()) {
          fs.unlinkSync(marker);
          fs.writeFileSync(marker, JSON.stringify(meta), { flag: "wx", mode: 0o600 });
          return marker;
        }
      } catch {}
      throw new Error(`intent ${intentId} is already dispatching (one live task per intent)`);
    }
    throw err;
  }
}

function releaseMarker(intentId) {
  if (!ID_RE.test(intentId || "")) return;
  try { fs.unlinkSync(dispatchMarker(intentId)); } catch {}
}

export const BlackboardGate = async (_ctx) => {
  return {
    "tool.execute.before": async (input, output) => {
      if (!enforceEnabled()) return;
      const tool = String((input && input.tool) || "").toLowerCase();
      if (tool !== "task") return;

      const { subagent, prompt } = taskArgs(output);
      const tokens = parseTokens(prompt);
      const hasAny = tokens.campaignId || tokens.intentId || tokens.owner || tokens.generation;
      const advisory = ADVISORY.has(subagent);

      if (advisory) {
        audit(tokens.campaignId, {
          decision: "allow", reason: "advisory", tool, subagent,
          session: (input && input.sessionID) || "", call: (input && input.callID) || "",
        });
        return;
      }

      if (!hasAny) {
        if (strictEnabled()) {
          deny("", "specialist dispatch requires CAMPAIGN_ID/INTENT_ID/OWNER/GENERATION; claim an intent first", {
            tool, subagent,
          });
        }
        return; // legacy/unmanaged dispatch: allowed outside strict mode
      }

      if (!tokens.campaignId || !tokens.intentId || !tokens.owner || !tokens.generation) {
        deny(tokens.campaignId, "incomplete dispatch lease token (need CAMPAIGN_ID, INTENT_ID, OWNER, GENERATION)", {
          tool, subagent,
        });
      }

      let intent;
      try {
        intent = validateLease(
          tokens.campaignId, tokens.intentId, tokens.owner, tokens.generation, subagent,
        );
      } catch (err) {
        deny(tokens.campaignId, `dispatch blocked: ${String(err && err.message ? err.message : err)}`, {
          tool, subagent, intent: tokens.intentId, owner: tokens.owner, generation: tokens.generation,
        });
      }

      try {
        acquireMarker(tokens.intentId, {
          campaign_id: tokens.campaignId, intent_id: tokens.intentId,
          owner: tokens.owner, generation: tokens.generation,
          subagent, session: (input && input.sessionID) || "", call: (input && input.callID) || "",
          started_at: new Date().toISOString(),
        });
      } catch (err) {
        deny(tokens.campaignId, String(err && err.message ? err.message : err), {
          tool, subagent, intent: tokens.intentId,
        });
      }

      audit(tokens.campaignId, {
        decision: "allow", reason: "leased", tool, subagent,
        intent: tokens.intentId, owner: tokens.owner, generation: tokens.generation,
        status: String((intent && intent.status) || ""),
        session: (input && input.sessionID) || "", call: (input && input.callID) || "",
      });
    },

    "tool.execute.after": async (input, output) => {
      if (!enforceEnabled()) return;
      const tool = String((input && input.tool) || "").toLowerCase();
      if (tool !== "task") return;
      // The `after` hook carries the tool args on INPUT (the before hook carries
      // them on OUTPUT). Do not read output.args here.
      const { subagent, prompt } = taskArgs({ args: (input && input.args) || {} });
      const tokens = parseTokens(prompt);
      if (!tokens.intentId) return;
      releaseMarker(tokens.intentId);
      audit(tokens.campaignId, {
        decision: "after", reason: "dispatch finished", tool, subagent,
        intent: tokens.intentId, owner: tokens.owner,
        session: (input && input.sessionID) || "", call: (input && input.callID) || "",
      });
    },
  };
};
