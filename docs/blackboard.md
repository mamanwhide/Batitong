# Campaign Blackboard — Facts, Intents, Hints (Phase 2A)

Status: **Phase 2A active; Phase 2B gate optional/experimental.** Implemented in
`mcp/api/blackboard.py` (store + leases + projection), `mcp/src/server.py` (MCP
tools), `mcp/api/http_server.py` (read-only API),
`frontend/src/components/campaign/BlackboardPanel.tsx` (dashboard tab), and
`conf/blackboard-gate.ts` (OpenCode dispatch gate). The gate is **not mounted by
default** because OpenCode 1.18.35 hangs on external plugins; lease fencing at
the MCP tool layer is active regardless.

This is the Cairn-inspired work graph, added **without** replacing Batitong's
existing lifecycle. Findings still go through `E1`; finalization still goes
through `E2`; RoE still governs exploitation. The blackboard is a coordination
and observability layer, not a second evidence store.

---

## 1. Why

At offensive scale, isolated findings and repeated dispatch are the two biggest
coordination losses:

- two specialists can work the same objective because the plan lives only in a
  prompt/context window;
- a replaced or timed-out worker can overwrite the result of a newer attempt;
- an operator cannot see *what is being worked on right now* without reading a
  long transcript;
- a resumed run has to re-derive the plan from findings.

The blackboard makes this explicit and durable:

- **facts** — safe summaries of what is known (asset/service/finding/access);
- **intents** — bounded work items with priority, dependencies, specialist, and
  an evidence gap;
- **hints** — operator/planner context that is not authorization.

## 2. Invariants

| Invariant | Rule |
|---|---|
| Evidence remains `E1` | The blackboard never pushes/upgrades a finding. |
| Finalization remains `E2` | Closing an intent does not finalize a campaign. |
| Single writer | The MCP server (inside the opencode container) writes; the web-api only reads snapshots. |
| Lease + fencing | Claim increments `generation`; only the matching `owner + generation` can finish/release. |
| Deduplication | Facts dedupe by `kind + key`; intents by a fingerprint; hints by normalized text. |
| Raw evidence policy | Storage is 0600 under the 0700 data dir. Access **value** (credentials/tokens) is never projected into a fact. |
| Advisory | A missing/empty blackboard never blocks a campaign. |

## 3. Storage

`mcp/data/blackboard/<campaign_id>.json` — 0600, atomic `os.replace`, per-campaign
`flock` (`<campaign_id>.lock`, 0600). Corrupt JSON is treated as empty and
rewritten on the next update; it never crashes the dashboard/MCP server.

```json
{
  "version": 1,
  "campaign_id": "camp_...",
  "updated_at": "2026-12-07T00:00:00Z",
  "facts": [
    {"id": "fact_...", "kind": "asset", "key": "host:443",
     "value": {"host": "example.com", "port": 443},
     "source": "agent", "confidence": "confirmed",
     "created_at": "...", "updated_at": "..."}
  ],
  "intents": [
    {"id": "intent_...", "title": "Exploit SQLi on /search",
     "objective": "prove data access", "plane": "web", "specialist": "pentest",
     "priority": 1, "status": "claimed", "depends_on": ["intent_..."],
     "evidence_gap": "no objective artifact", "fingerprint": "...",
     "lease": {"owner": "pentest", "generation": 2, "expires_at": "..."},
     "created_at": "...", "updated_at": "...",
     "finished_at": "", "outcome": "", "result_fact_id": ""}
  ],
  "hints": [
    {"id": "hint_...", "text": "Operator: focus on the partner portal",
     "source": "operator", "created_at": "..."}
  ]
}
```

Caps: 500 explicit facts, 200 intents, 100 hints. Terminal intents are pruned
oldest-first when the cap is exceeded.

## 4. Lease / fencing semantics

- `propose_intent` creates `status=proposed`, `lease.generation=0`.
- `claim_intent(owner, lease_seconds)`:
  - if another owner holds an unexpired lease → `leased` (pick another intent;
    do not wait);
  - otherwise increments `generation` and sets `expires_at`.
- `finish_intent(owner, generation, status)`:
  - rejects with `stale_lease` unless both match the current lease;
  - `done | blocked | abandoned` are terminal; `released` returns the intent to
    `proposed` for another worker.
- An expired lease can be reclaimed by another worker; the old worker's
  generation is then stale.

This is the same fencing idea as NetScan's lease generation, scoped to a
single-campaign work item.

## 5. Fact projection (safe by construction)

`snapshot()` merges persisted explicit facts with deterministic projections from
the existing stores:

| Source | Fact kind | Included fields |
|---|---|---|
| target | `asset` | host, ip, target/project id, engagement mode |
| vulnerabilities | `finding` | title, severity, status, category, CVSS |
| infrastructure | `asset` | node type, label, host, ip, port, service |
| access | `access` | kind, obtained_from, scope, usable_for, privilege, finding ids |

**Access `value` is deliberately excluded** — it can contain credentials/tokens.
The blackboard is an index of what exists, not a second loot store. Explicit
facts should also be summaries, never raw secrets.

Projected facts are computed on read and are not persisted, so they always
reflect the live campaign.

## 6. MCP tools

Added in `mcp/src/server.py`:

| Tool | Purpose |
|---|---|
| `dashboard_blackboard_snapshot` | Read counts, open intents, facts, hints, lease warnings, next actions. |
| `dashboard_blackboard_add_fact` | Upsert a safe summary fact (deduped by kind+key). |
| `dashboard_blackboard_add_hint` | Add an operator/planner hint (deduped). |
| `dashboard_blackboard_propose_intent` | Create a deduped, prioritized work item. |
| `dashboard_blackboard_claim_intent` | Lease an intent; returns the fencing generation. |
| `dashboard_blackboard_finish_intent` | Complete/block/abandon/release with fencing. |
| `dashboard_blackboard_seed_intents` | Deterministically convert `dashboard_next_moves` directives into <= 8 intents. |

All tools are advisory and return `{ok:false, error}` instead of raising into the
agent loop.

## 7. Dashboard API / UI

- `GET /api/v1/campaigns/{id}/blackboard` — read-only snapshot; auth inherited.
- Campaign detail → **Blackboard** tab:
  - summary counters (open/claimed/facts/hints/expired leases);
  - open intents with priority, status, specialist, lease owner/generation;
  - facts grouped by kind with `projected` vs explicit source;
  - hints;
  - a note that the view is read-only.

## 8. Recommended workflow (bounded)

Prompt integration (already applied and mirrored to `batitong-settings/agents`):
the three orchestrator modes and the common specialist harness now contain a
bounded BLACKBOARD section. It explicitly says the graph is advisory, that
findings still go through `E1`, and that an empty/unavailable blackboard must
never stall or reduce offensive depth.

1. After recon/planning, the orchestrator calls
   `dashboard_blackboard_seed_intents(campaign_id, 8)` (or proposes the top plan
   steps directly).
2. Before dispatching a specialist, it calls `dashboard_blackboard_snapshot`,
   claims the matching intent, and passes `INTENT_ID / OWNER / GENERATION` to the
   specialist.
3. The specialist does the work and records a compact fact (no raw secrets).
4. The specialist or orchestrator calls
   `dashboard_blackboard_finish_intent(...)` with the lease proof.
5. `dashboard_next_moves` remains the authoritative next-action surface; the
   blackboard only makes the chosen work visible and exclusive.

Do not poll the blackboard in a loop. One snapshot per dispatch wave is enough.

Safety net: `dashboard_next_moves` auto-seeds the same deduped, bounded intents
(max 8) for a **live** campaign, so the work graph populates even if the
orchestrator forgets the explicit seed call. It never seeds a completed/failed
campaign and never writes findings.

## 9. Tests

`mcp/tests/test_blackboard.py` (stdlib unittest) covers:

- fact/hint/intent dedupe and upsert;
- claim/finish fencing and stale-generation rejection;
- expired-lease reclaim and release-to-proposed;
- safe projection (access `value` never appears in a snapshot);
- seed-intent dedupe;
- 0600/0700 permissions and corrupt-state recovery.

CI runs the whole `mcp/tests` suite in `.github/workflows/validate.yml`.

## 10. Phase 2B — OpenCode dispatch gate (optional/experimental)

The intended enforcement point is OpenCode's built-in `task` tool. The gate is
implemented in `conf/blackboard-gate.ts` and unit-tested, **but it is NOT mounted
into `~/.config/opencode/plugin/` by the shipped stack.**

> **Upstream blocker (OpenCode 1.18.35):** the external-plugin loader makes
> `opencode models`, `opencode mcp list`, and `opencode debug` hang whenever any
> plugin file exists in the plugin directory — even a 0-byte file. In production
> this caused campaign launches to stall before session creation, and made the
> model roster query time out (hiding same-provider fallback peers). The plugin
> mount was therefore removed. This is an OpenCode loader bug, not a blackboard
> lease bug.

What the optional gate does when a compatible OpenCode version is used:

1. Only `task` calls are inspected; all other tools are untouched.
2. Advisory agents (`planner`, `verifier`, `tester`, `oracle`, `curator`,
   `general`, `explore`) are never gated.
3. If the task prompt carries `CAMPAIGN_ID / INTENT_ID / OWNER / GENERATION`, the
   plugin reads `blackboard/<campaign>.json` and requires:
   - the intent exists and is `claimed` or `running`;
   - `lease.owner` and `lease.generation` match exactly;
   - the lease has not expired;
   - `intent.specialist` (when set) matches `subagent_type`.
4. It atomically creates `.dispatch/<intent_id>.lock`, so the same intent cannot
   have two live task workers; `tool.execute.after` releases it. Stale markers
   are reclaimed after `BATITONG_BLACKBOARD_DISPATCH_TTL_S` (default 7200 s).
5. Every allow/deny is appended to `<campaign>.dispatch.jsonl` (0600) and shown
   in the dashboard's **Dispatch Gate** panel.

Modes (only relevant when the optional gate is mounted):

| Env | Default | Behavior |
|---|---|---|
| `BATITONG_BLACKBOARD_ENFORCE` | `1` | `0` disables the gate entirely. |
| `BATITONG_BLACKBOARD_STRICT` | `0` | `1` blocks **unmanaged** specialist dispatch (no lease tokens); managed-only mode allows legacy calls. |

The gate fails **closed** for managed dispatch: a missing/corrupt blackboard,
expired lease, stale generation, or duplicate in-flight intent produces a
`BLACKBOARD_GATE:` tool error the orchestrator can recover from. It never reads
provider credentials or campaign evidence.

### What is enforced today (safe path)

- **MCP tool layer:** `propose/claim/finish` use lease + generation fencing;
  a stale worker cannot complete a re-leased intent; facts/intents are deduped.
- **Prompt layer:** orchestrator modes and the common harness instruct the
  orchestrator to seed/claim/finish intents; this is advisory, not a hard gate.
- **Audit layer:** the dashboard shows open/claimed intents and lease warnings.
  `dispatch_audit` stays empty unless the optional plugin is mounted.

This preserves campaign reliability while keeping the coordination graph and
fencing semantics correct. Hard `task` enforcement waits for an OpenCode release
whose plugin loader does not hang non-interactive commands.

## 11. Non-goals (later phases)

- Automatic intent creation from every finding/goal event.
- A full event-sourced ledger (`task/attempt/event`) — still Phase 3.
- Intercept/approval `allow/deny/ask` (ARTEX) — Phase 3.
