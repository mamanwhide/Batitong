/**
 * Unit tests for conf/blackboard-gate.ts (Phase 2B).
 *
 * No dependencies: Node 22 type-stripping is enough. Run:
 *   node --experimental-strip-types scripts/test-blackboard-gate.mjs
 */
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const dir = fs.mkdtempSync(path.join(os.tmpdir(), "bb-gate-"));
process.env.BATITONG_BLACKBOARD_DIR = dir;

const cid = "camp_1";
const iid = "intent_abc";
const future = new Date(Date.now() + 30 * 60 * 1000).toISOString();
fs.writeFileSync(path.join(dir, `${cid}.json`), JSON.stringify({
  version: 1,
  campaign_id: cid,
  intents: [{
    id: iid,
    status: "claimed",
    specialist: "wordpress",
    lease: { owner: "wordpress", generation: 1, expires_at: future },
  }],
}), { mode: 0o600 });

const { BlackboardGate } = await import("../conf/blackboard-gate.ts");
const hooks = await BlackboardGate({});

function task(prompt, subagent = "wordpress") {
  return {
    input: { tool: "task", sessionID: "ses_1", callID: "call_" + Math.random() },
    output: { args: { subagent_type: subagent, prompt } },
  };
}

async function before(prompt, subagent) {
  const { input, output } = task(prompt, subagent);
  await hooks["tool.execute.before"](input, output);
  return { input, output };
}

async function allow(prompt, subagent) {
  const { input, output } = await before(prompt, subagent);
  await hooks["tool.execute.after"](
    { ...input, args: output.args },
    { title: "", output: "", metadata: {} },
  );
}

async function deny(prompt, subagent, re) {
  const { input, output } = task(prompt, subagent);
  await assert.rejects(
    () => hooks["tool.execute.before"](input, output),
    (err) => {
      assert.match(String(err.message), /BLACKBOARD_GATE/);
      if (re) assert.match(String(err.message), re);
      return true;
    },
  );
}

const valid = `TARGET: x CAMPAIGN_ID="${cid}" INTENT_ID="${iid}" OWNER="wordpress" GENERATION="1"`;

const inFlight = await before(valid);
assert.ok(fs.existsSync(path.join(dir, `.dispatch/${iid}.lock`)), "before hook creates marker");
await deny(valid, "wordpress", /already dispatching/);
await hooks["tool.execute.after"](
  { ...inFlight.input, args: inFlight.output.args },
  { title: "", output: "", metadata: {} },
);
assert.ok(fs.existsSync(path.join(dir, `.dispatch/${iid}.lock`)) === false, "after hook releases marker");

await deny(`TARGET: x CAMPAIGN_ID="${cid}" INTENT_ID="${iid}" OWNER="other" GENERATION="1"`, "wordpress", /leased to/);
await deny(`TARGET: x CAMPAIGN_ID="${cid}" INTENT_ID="${iid}" OWNER="wordpress" GENERATION="2"`, "wordpress", /stale GENERATION/);
await deny(`TARGET: x CAMPAIGN_ID="${cid}" INTENT_ID="${iid}" OWNER="wordpress" GENERATION="1"`, "graphql", /targets specialist/);

await allow("TARGET: x", "planner");
await allow("TARGET: x", "verifier");
await allow("TARGET: x", "wordpress");

process.env.BATITONG_BLACKBOARD_STRICT = "1";
await deny("TARGET: x", "wordpress", /requires CAMPAIGN_ID/);
process.env.BATITONG_BLACKBOARD_STRICT = "0";

process.env.BATITONG_BLACKBOARD_ENFORCE = "0";
await allow("TARGET: x", "wordpress");
process.env.BATITONG_BLACKBOARD_ENFORCE = "1";

const state = JSON.parse(fs.readFileSync(path.join(dir, `${cid}.json`), "utf8"));
state.intents[0].lease.expires_at = new Date(Date.now() - 1000).toISOString();
fs.writeFileSync(path.join(dir, `${cid}.json`), JSON.stringify(state));
const expired = await (async () => {
  const { input, output } = task(`TARGET: x CAMPAIGN_ID="${cid}" INTENT_ID="${iid}" OWNER="wordpress" GENERATION="1"`);
  try {
    await hooks["tool.execute.before"](input, output);
    return null;
  } catch (e) {
    return e;
  }
})();
assert.ok(expired && /expired/.test(String(expired.message)), "expired lease must be rejected");

const audit = fs.readFileSync(path.join(dir, `${cid}.dispatch.jsonl`), "utf8");
assert.ok(audit.includes('"decision":"allow"'), "allow audit written");
assert.ok(audit.includes('"decision":"deny"'), "deny audit written");

console.log("blackboard-gate tests OK", {
  auditLines: audit.trim().split("\n").length,
});
