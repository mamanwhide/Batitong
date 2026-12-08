# Campaign Runtime — Phase 0 Design + Phase 1 Implementation Contract

Status: **Phase 0 approved; Phase 1 implemented** in
`mcp/api/campaign_runtime.py`, `mcp/api/http_server.py`, and the campaign-detail
retest controls. Auto-retest is OFF by default. Everything not marked `[P1]`
remains explicitly deferred.

Scope: strengthen Batitong's campaign reliability and offensive scale using two
proven patterns from sibling projects:

- **Cairn** — an explicit dispatcher/worker model with bounded concurrency,
  leases, and state-change-first control.
- **ARTEX** — a durable scheduler with triggers and watermarks.

This document is the contract for `mcp/api/campaign_runtime.py`. It is written
before code so the runtime cannot silently change PGRS invariants.

---

## 1. Current end-to-end workflow (verified)

Understanding the existing flow is mandatory: the runtime must attach to it, not
replace it.

```
UI / CLI
  └─ POST /api/v1/launch                     mcp/api/http_server.py:4003
       └─ launch_campaign()                  validates target/flags
            └─ _spawn_launch()               http_server.py:4140
                 ├─ resolve model (pin > MODEL flag > adaptive router)
                 ├─ write launch_<id>.log + launch_<id>.prompt (0600)
                 └─ Popen([batitong.sh, prompt, --agent <mode>, --model <id>])
                      └─ docker compose exec opencode opencode run ...
                           └─ orchestrator agent
                                ├─ dashboard_init_campaign   -> live_push.py:1223
                                │     campaign_id = camp_<day>_<session_id>
                                ├─ specialists (parallel, prompt-driven)
                                │     └─ MCP tools -> toolbox / evidence
                                ├─ dashboard_push_finding    -> _qualify_finding (E1)
                                ├─ dashboard_finalize_campaign -> coverage gate (E2)
                                └─ report
       └─ _register_fallback()               E5 watchdog state
  └─ _launch_reaper()                        http_server.py:3945 (every ~3s)
       ├─ proc.poll() -> _reap_or_fallback()
       │     ├─ model fallback / resume (same launch_id, new proc)
       │     └─ _finalize_launch_campaign()   auto-report if agent skipped it
       └─ _reconcile_orphaned_campaigns()    every ~2 min after web-api restart
  └─ _proxy_pool_maintainer()                http_server.py:3981 (every 20s)
```

Key facts the runtime must respect:

1. **A campaign is created by the agent**, not by `/launch`. `launch_id` and
   `campaign_id` are correlated later by scanning the launch log for the
   `dashboard_init_campaign` session id (`http_server.py:2602`).
2. **One launch may produce several campaign records** across model fallbacks;
   the current/live one is the newest (`_campaign_for_launch_log`).
3. **E5 already owns recovery**: die-early, crash-tail, early stall, mid-run
   hang, model fallback, and true session resume. The runtime must never
   duplicate or race that logic.
4. **`_LAUNCH_PROCS` is in-memory** and lost on a web-api restart; the reaper
   reconciles orphaned campaigns against real in-container workers.
5. **JSON storage is the raw evidence plane** (0700 dirs / 0600 files, atomic
   `os.replace`). The runtime must use the same permissions and never expose
   provider-bound secrets.
6. **The UI/API is auth-gated** by the dashboard middleware
   (`http_server.py:196`); new routes inherit it automatically.

---

## 2. Invariants (must not regress)

| Invariant | Source | Runtime rule |
|---|---|---|
| Total mediation | PGRS μ | Runtime never executes tools; it only spawns the existing launcher. |
| Evidence gate `E1` | `live_push._qualify_finding` | Runtime never writes findings or changes status. |
| Coverage gate `E2` | `live_push.compute_coverage` | Auto-retest is opt-in and never bypasses finalization. |
| E5 single-live / recovery | `_launch_reaper`, `_reap_or_fallback` | Runtime waits for the active run to end; it does not kill/supersede. |
| Raw evidence + redaction | `json_storage`, redactor | Runtime stores no model prompts containing secrets; no new egress path. |
| Campaign id derivation | `live_push.init_live_campaign` | Runtime never synthesizes campaign ids. |
| One live campaign per launch | `_supersede_launch_campaign` | Runtime cap defaults to **1 queued launch**; manual `/launch` paths are unchanged. |

---

## 3. Gap analysis → selected slices

| Pattern | Source | Batitong today | Phase 1 decision |
|---|---|---|---|
| Durable scheduler + trigger watermark | ARTEX `server/scheduler.go` | One-shot `/launch`, manual `/continue` | **Implement** durable retest/continue jobs with watermarks. |
| Bounded concurrency / per-worker cap | Cairn `dispatch.yaml` | In-memory `_LAUNCH_PROCS`, single-live implicit | **Implement** launch admission: global + per-provider caps, Zen cooldown gate. |
| Facts/Intents/Hints blackboard | Cairn `dispatcher-design.md` | Prompt-driven orchestration, target intel/next moves | Phase 2A: implemented advisory graph ([blackboard.md](blackboard.md)); enforcing dispatch through intents is Phase 2B. |
| Request-level LLM queue | Cairn worker quota | Zen forwarder retry budget + account cooldown | **Defer**: a second queue around streaming SSE risks head-of-line blocking; measure first. |
| Intercept `allow/deny/ask` | ARTEX `intercept/` | Mode ceiling + prompt rules | Defer to Phase 3. |
| Traffic recorder | ARTEX `traffic/` | Artifacts + proxy logs | Defer to Phase 3. |

Why launch-level rather than request-level quota in Phase 1:

- The forwarder already serialises egress attempts, honours `Retry-After`, and
  hard-stops on account-level 429. A second queue at the same layer can only add
  latency and new timeout modes.
- Batitong's documented recovery model is **single-live campaign**. The real
  quota bug is *starting doomed runs during cooldown* and *losing the run when
  quota returns*. A durable launch queue fixes both deterministically.
- Request-level concurrency inside a campaign is controlled by opencode's agent
  scheduler; capping it from Python is not possible without changing opencode.

---

## 4. Phase 1 architecture

### 4.1 New module

`mcp/api/campaign_runtime.py` — stdlib only, no FastAPI/opencode imports. It is
unit-testable in isolation and injected with callbacks from `http_server.py`.

```
CampaignRuntime(state_path, hooks)
  hooks.launch(job)              -> (launch_id, pid)
  hooks.admit(job)               -> (ok: bool, reason: str, retry_after_s: int)
  hooks.launch_alive(launch_id)  -> bool
  hooks.campaign(campaign_id)    -> dict | None
  hooks.now()                    -> epoch seconds
```

### 4.2 State file

`mcp/data/runtime.json` (created 0600, parent 0700, atomic replace, `flock`).

```json
{
  "version": 1,
  "updated_at": "2026-12-06T19:00:00Z",
  "started_at": "2026-12-06T18:59:00Z",
  "last_tick_at": "2026-12-06T19:00:05Z",
  "jobs": [
    {
      "id": "job_ab12cd34ef56",
      "campaign_id": "camp_20261206_ses_x",
      "target": "example.com",
      "mode": "pentest",
      "prompt": "TARGET: example.com MODE=\"pentest\" ...",
      "model": "opencode/big-pickle",
      "reason": "operator|auto_terminal",
      "status": "pending|running|done|failed|cancelled",
      "created_at": "...",
      "next_run_at": "...",
      "interval_seconds": 0,
      "max_runs": 1,
      "runs": 0,
      "attempts": 0,
      "max_attempts": 3,
      "last_launch_id": "",
      "last_run_at": "",
      "last_error": "",
      "last_admission": ""
    }
  ],
  "watermarks": {
    "auto_terminal": {"camp_...": {"at": "...", "status": "failed"}},
    "target_day": {"example.com": {"day": "2026-12-06", "count": 1}}
  },
  "stats": {"ticks": 0, "launched": 0, "deferred": 0, "failed": 0}
}
```

Rules:

- **Additive**: unknown top-level keys are preserved; `version` gates future
  migrations.
- **Corrupt file**: copy to `runtime.json.corrupt.<epoch>` and start empty; never
  crash the dashboard.
- **Bounded**: keep at most 200 terminal jobs (newest first); active jobs are
  never pruned.

### 4.3 Job state machine

```
pending ──admit──> running ──launch exits──> done
   │                  │
   │                  └─ interval>0 and runs<max_runs ─> pending (next=now+interval)
   ├─ admission denies ─> pending (next=now+retry_after, last_admission=reason)
   ├─ launch error ─> pending (backoff) ─> failed (attempts>=max)
   └─ cancel ─> cancelled
```

Semantics:

- **At-most-one active job per campaign** (`pending`/`running`). Scheduling again
  updates the existing job (idempotent), never duplicates.
- **At-least-once launch**: a crash between `launch()` and state save can cause a
  retry. Duplicate prevention is admission (active-run detection), not a
  distributed lock. This is acceptable for a single-node control plane.
- **No job is marked `done` while its launch is alive.** `launch_alive` is the
  authority; campaign status is only an admission hint.
- **On runtime start**, a persisted `running` job whose `runs >= max_runs` is
  marked `done` (`last_error="runtime restarted; launch assumed complete"`) so a
  one-off retest is never duplicated. A job with runs remaining is moved to
  `pending` with a 120 s delay; admission then sees the real live worker (or
  not) and avoids double-launching the current run.

### 4.4 Scheduler loop

- Runs in the **web-api** process (same place as `_launch_reaper`), because that
  process already owns `_spawn_launch`, `_LAUNCH_PROCS`, and Docker access.
- `asyncio` task every `BATITONG_RUNTIME_TICK_S` (default 5 s), executing
  `await asyncio.to_thread(runtime.tick)`.
- Tick is cheap: load state, reconcile running jobs, admit due jobs, save
  atomically. The `docker exec` worker probe is cached for 30 s and exists to
  detect workers that survived a web-api restart (the in-memory registry is
  always counted too).

### 4.5 Admission / quota governor `[P1]`

Ordered checks (first denial wins; job stays pending with a retry delay):

1. **Source campaign live?** If the job's source campaign is still `live`, wait
   60 s. A retest must not race the run it is meant to follow.
2. **Global active runs cap** (`BATITONG_RUNTIME_MAX_ACTIVE`, default 1).
   Counts in-memory live launches plus real `opencode run TARGET:` workers
   (cached 30 s) so a web-api restart cannot double-launch. This cap gates
   **queued runtime jobs only**; direct `/launch`, `/prompt`, `/continue`, and
   `/mobile/analyze` keep their existing behavior. A future phase can move the
   same gate in front of `_spawn_launch` for every caller.
3. **Per-provider cap** (`BATITONG_RUNTIME_MAX_PER_PROVIDER`, default 1).
   Counts **running** scheduler jobs with the same provider prefix. Pending
   jobs do not count against their own admission.
4. **Zen account cooldown** (`PROXY_MANAGER.snapshot()`):
   `account_cooldown_remaining_s > 0` → wait that long (+ jitter).
5. **Zen dead egress**: `direct_healthy == false` and
   `healthy_proxy_count == 0` → wait `direct_cooldown_remaining_s` or 300 s.
   `require_canary` is **not** a reason to block DIRECT; the forwarder only
   applies the canary filter to proxies.

The governor never consumes quota itself. It only decides *when* the existing
launcher is allowed to start. This keeps the Zen forwarder's 429 taxonomy,
retry budget, canary, and redaction untouched.

### 4.6 Auto-retest policy `[P1, default OFF]`

- `BATITONG_RUNTIME_AUTO_RETEST=0` by default (no behavior change).
- When set to `failed`, `partial`, or `failed,partial`:
  - only terminal campaigns with that status are eligible;
  - never auto-retest `aborted` (superseded/orphan) or `completed`;
  - dedupe: one job per campaign; skip if a newer campaign exists for the same
    target (the operator already continued);
  - per-target daily cap `BATITONG_RUNTIME_AUTO_RETEST_MAX_PER_DAY` (default 2);
  - delay `BATITONG_RUNTIME_AUTO_RETEST_DELAY_S` (default 900 s);
  - `max_runs=1`.
- The watermark `auto_terminal[campaign_id]` prevents double-firing when the
  reaper finalizes the same campaign more than once.

When enabled, this turns "quota exhausted → dead campaign" into "quota
exhausted → one bounded, cooldown-aware retry", without an unbounded loop.

### 4.7 API `[P1]`

All routes inherit the dashboard auth middleware.

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/api/v1/runtime/status` | Limits, active runs, cooldowns, jobs, last tick. |
| `GET` | `/api/v1/campaigns/{id}/schedule` | Jobs for one campaign. |
| `POST` | `/api/v1/campaigns/{id}/schedule` | Create/update a retest job. Body: `delay_seconds`, `interval_seconds`, `max_runs`, `reason`. |
| `DELETE` | `/api/v1/runtime/jobs/{job_id}` | Cancel a pending/running job (running launch is not killed). |

Validation: delay `0..604800`, interval `0` or `300..604800`, max_runs `1..10`,
reason `<=200` chars. Target and mode are re-derived from the existing campaign
via the same `_build_continue_prompt` used by `POST /continue`, then re-validated
with `_SAFE_TARGET` and `_SAFE_MODEL`.

### 4.8 UI `[P1, minimal]`

Campaign detail page:

- **Retest** action for non-live campaigns: schedules a one-off run after 15 min
  (default), idempotent.
- A small status line when a job exists: next run, status, cancel.
- No new global page; runtime status is exposed by the API for operators and
  future UI work.

---

## 5. Failure semantics

| Failure | Behavior |
|---|---|
| `launch()` raises | `attempts++`, exponential backoff (30 s → 1 h), then `failed`. |
| Launch exits immediately / no campaign | Job `done`; `last_launch_id` and log remain for audit. |
| Web-api restart | `running` jobs requeued after 120 s; admission re-checks real workers. |
| Runtime JSON lock held | Tick waits (`flock` with timeout); API returns 503 on lock timeout. |
| Corrupt JSON | Quarantine `.corrupt.*`, start empty, log; dashboard stays up. |
| Zen account cooldown | Job stays pending; no launch attempt, no quota burn. |
| Operator stops campaign | Job remains; if it was a retest, admission waits for terminal state. |
| E5 fallback respawn | Same launch_id remains alive; runtime does not interfere. |

---

## 6. Security

- No new shell surface: the runtime calls the existing `_spawn_launch`, which
  uses an argv list and the existing target/model validators.
- Prompts are re-validated before storage; no secrets are added.
- State file is 0600 under the 0700 data dir; no provider-bound data.
- API is auth-gated; job ids are server-generated hex.
- The runtime never reads proxy credentials or writes provider requests.

---

## 7. Test plan (`[P1]`)

Deterministic unit tests (`mcp/tests/test_campaign_runtime.py`, stdlib unittest):

1. schedule is idempotent per campaign;
2. global cap defers, then launches when released;
3. account cooldown defers with the right `next_run_at`;
4. launch error backoff → failed after `max_attempts`;
5. interval job reschedules after a completed run;
6. restart requeues `running` jobs;
7. cancel prevents launch;
8. corrupt state is quarantined;
9. atomic write leaves 0600/0700;
10. auto-retest honors status filter, watermark, and per-target daily cap.

Integration checks (manual, no active campaign):

- `GET /runtime/status` returns sane defaults;
- schedule a job for a non-live campaign → appears as `pending`;
- with a live campaign, admission defers (`active-run cap`);
- cancel removes it;
- restart web-api with a pending job → job survives and runs once.

### Acceptance criteria

- No change to existing launch/continue/stop/fallback behavior when the runtime
  has no jobs.
- No duplicate launch **by the runtime** while a worker is live (manual
  `/launch` paths are outside this gate).
- A job scheduled during Zen account cooldown does not launch until the cooldown
  expires.
- Runtime state survives a web-api restart.
- `E1`–`E9`, redaction, raw-evidence permissions, and all existing API routes
  remain unchanged.

---

## 8. Implementation map

| File | Change |
|---|---|
| `mcp/api/campaign_runtime.py` | New: store, state machine, scheduler, admission policy, watermarks. |
| `mcp/tests/test_campaign_runtime.py` | New: deterministic unit tests. |
| `mcp/api/http_server.py` | Add runtime hooks, startup task, 4 routes, `_build_continue_prompt`/`_resolve_launch_model` refactor, auto-retest hook in `_finalize_launch_campaign`. |
| `docker-compose.yml`, `docker-compose-dev.yml` | Pass runtime env vars to `web-api` (defaults preserve behavior). |
| `.github/workflows/validate.yml` | Run the stdlib-only runtime tests in CI. |
| `frontend/src/api/campaigns.ts` | Runtime job types + API calls. |
| `frontend/src/pages/CampaignDetailPage.tsx` | Retest action + job status/cancel. |
| `docs/README.md` | Index this contract. |
| `docs/architecture-benchmark.md` | Link Phase 0/1 scope. |

---

## 8.1 Known limitations (intentional, Phase 1)

- The per-provider cap counts **runtime jobs**, not manual launches or E5
  fallback respawns. The global cap additionally observes real workers, but a
  provider cap above 1 can still be bypassed by manual launches.
- `cancel` does not kill a launch already in flight (the spec explicitly keeps
  that destructive action in the existing Stop endpoint).
- A launch that dies before the agent calls `dashboard_init_campaign` leaves no
  campaign; the job is marked `done` with `last_launch_id` for audit.
- Auto-retest is opt-in and bounded by a watermark + per-target daily cap. It
  creates a new campaign (same target), because campaign ids are derived from
  the MCP session.
- `BATITONG_RUNTIME_MAX_ACTIVE > 1` is not recommended yet: `_spawn_launch`
  rewrites the shared `opencode.json` agent models, so concurrent launches with
  different models can race that file. Keep the default 1 until per-launch
  provider/model isolation lands.

## 9. Explicit non-goals (Phase 2+)

- Request-level semaphore inside the Zen/DeepSeek gateways.
- `new_finding` / `goal_met` event triggers (needs an event bus and cross-process
  writer; polling would duplicate).
- Intercept/approval `allow/deny/ask` and traffic recorder (ARTEX).
- Multi-node coordination (Postgres/Redis). Single-node SQLite/JSON + `flock`
  is intentional until there is a measured need.
