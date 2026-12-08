# Redaction & User Visibility Audit

Status: **audit + fixes applied**. Goal: provider-bound traffic is redacted; the
authenticated operator UI/storage is the **raw evidence plane** and must show
the real flow and values.

---

## 1. Intended architecture

```
MCP tool args/results  ──►  opencode agent  ──►  provider egress
        │                         │                    │
        │                         │                    ├─ Zen forwarder :18885
        │                         │                    └─ LLM gateway   :18888
        │                         │                          (redactor.js)
        │                         │                    __BTNG_SEC_<16hex>__
        │                         │
        ├─ dashboard storage (mcp/data, 0600)  ◄── RAW evidence
        └─ dashboard/terminal UI               ◄── RAW evidence
```

- **Provider-bound** request bodies are tokenized by `conf/redactor.js`.
- The MCP detokenizer (`mcp/src/redaction_middleware.py` +
  `mcp/api/redaction.py`) restores tokens in tool arguments before execution and
  before dashboard writes.
- Dashboard storage, reports, findings, artifacts, access/loot, and the
  authenticated terminal are **raw** and owner-only (0700/0600).
- Correlation ids (`session_id`, `campaign_id`, `target_id`, `intent_id`,
  `node_id`) are **not secrets** and must stay visible.

## 2. What the audit found

### 2.1 Correct

- Latest campaigns (`camp_example_09`, `camp_example_10`) have
  **zero** `__BTNG_SEC_*` tokens and zero `<redacted>`/`***` markers in campaign
  JSON and vulnerabilities.
- Findings/access/reports are stored raw; only the provider egress is tokenized.
- The frontend performs only HTML sanitization (DOMPurify) for XSS; it does not
  mask data.

### 2.2 User-side masking (real, now fixed)

| Source | Evidence | Cause | Fix |
|---|---|---|---|
| Launch/campaign terminal | 56 `__BTNG_SEC_*` tokens in `mcp/data/logs` (55 were `session_id` in the Dec 5 client-a log; 1 command value in the Dec 7 merchant log) | The WebSocket streamed opencode's provider-view output verbatim | `_follow_launch_log`/`_follow_campaign_log` now detokenize **per line** before sending to the authenticated user |
| CLI `./batitong.sh --log` | `opencode export` includes provider-view tokens | Export was not detokenized | `batitong.sh --log` pipes the export through the loopback detokenizer |
| Launch → campaign correlation | Old tokenized `session_id` broke log scanning | `_campaign_for_launch_log`/`_launch_prompt_for_campaign`/`session_log_path` matched the token, not the raw id | Correlation reads now detokenize the log before matching; verified: `launch_example_01` now resolves to `camp_example_11` |
| Raw evidence | `camp_example_12` `vuln_890f7d` raw_response has `"client_secret":"<redacted>"`; `camp_example_01` `vuln_6f9232` has a `<redacted>` Sentry DSN | The **agent** substituted `<redacted>` instead of storing raw/preserving `__BTNG_SEC_*` | `push_finding` now rejects findings whose evidence contains `<redacted>`/`[redacted]`, or `***` next to a secret-like key, with a re-capture directive. Report adds an evidence-integrity note for legacy findings. |
| Report duration | New campaigns still showed `Test Duration: N/A` | A sub-agent wrote the report with duration 0; a later finalize preserved it | `_patch_report_duration` patches the final duration before save; latest reports now show `43m 20s` and `1h 13m` |

Note: the 55 `session_id` tokens were caused by the old `SECRET_KEY_RE` including
`session`/`session_id`. That was already removed; the old log remains tokenized
on disk but is detokenized for correlation/terminal/CLI. It no longer affects
new sessions.

## 3. Intentional summaries (not masking)

- **Blackboard facts** omit access `value` (credential/token) and keep a safe
  summary; the raw access record is available in the Evidence/access store. This
  prevents the blackboard from becoming a second loot store, not from hiding
  operator detail.
- **Loot extraction** ignores values that are literally `***`/`<redacted>` so a
  placeholder is not displayed as a working credential. It does not alter raw
  findings; it only skips useless placeholder loot.
- **Phase 2B dispatch gate** is disabled (OpenCode plugin-loader hang); it is not
  a data mask. Lease/fencing is enforced at MCP tools.

## 4. Rules going forward

1. Provider egress: tokenized (`__BTNG_SEC_*__`).
2. Dashboard/storage/terminal/CLI export: raw, owner-only.
3. Agents must preserve `__BTNG_SEC_*__` tokens exactly; never write
   `<redacted>`/`***` into raw evidence fields.
4. `push_finding` rejects agent-written placeholders in evidence; re-capture and
   re-push instead.
5. Correlation ids are never treated as secrets.
6. Only credentials/PII are tokenized; identifiers stay visible.

## 5. Verification

- 44 unit tests pass, including evidence-placeholder detection and
  `push_finding` rejection.
- `_detokenize_for_user` replaces an existing vault token and leaves unknown
  tokens intact.
- `_campaign_for_launch_log("launch_example_01")` now returns
  `camp_example_11`.
- Latest two campaign reports patched to real durations (`43m 20s`, `1h 13m`).
- Latest campaign storage contains 0 provider tokens and 0 agent placeholders.
