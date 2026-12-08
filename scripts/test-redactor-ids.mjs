/**
 * Regression test: correlation ids must not be tokenized as secrets.
 *
 * The 2026-12-07 campaign stalled because `session_id` was forced through the
 * redactor; the provider saw `__BTNG_SEC_*__` in its own tool call and spent
 * reasoning turns trying to reconcile it. Session/campaign identifiers are not
 * credentials. Real secrets (api_key, token, cookie) must still be tokenized.
 *
 * Run: node scripts/test-redactor-ids.mjs
 */
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const vault = fs.mkdtempSync(path.join(os.tmpdir(), "btng-vault-"));
process.env.BATITONG_REDACTION_VAULT = vault;

const { redactJsonRequest } = await import("../conf/redactor.js");

const args = JSON.stringify({
  session_id: "deadbeef",
  campaign_id: "camp_20260101_deadbeef",
  target_id: "tgt_deadbeef",
  api_key: "sk-test-super-secret-value",
});
const body = {
  messages: [{
    role: "assistant",
    tool_calls: [{
      id: "call_1",
      type: "function",
      function: { name: "dashboard_init_campaign", arguments: args },
    }],
  }],
};
const result = redactJsonRequest(JSON.stringify(body));
assert.ok(result.count >= 1, "the test secret must be tokenized");
assert.match(result.text, /deadbeef/, "session_id must remain visible");
assert.match(result.text, /camp_20260101_deadbeef/, "campaign_id must remain visible");
assert.match(result.text, /tgt_deadbeef/, "target_id must remain visible");
assert.match(result.text, /__BTNG_SEC_[a-f0-9]{16}__/, "real secret must be tokenized");

console.log("redactor-id regression OK", { redactions: result.count });
