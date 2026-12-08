# Mode & Domain Gap Analysis — 3 Latest Campaigns + Redteam (2026-12-07)

Status: **analysis + implemented hardening**. This document compares the last
three completed campaigns, isolates real inconsistencies from legitimate
mode/domain differences, and records the fixes applied to the engine.

Dataset:

| # | Campaign | Mode | Target | Findings | Stored status | Recomputed complete |
|---|---|---|---|---|---|---|
| 1 | `camp_example_01` | **pentest** | `example.com` | 12 (1 med, 10 low, 1 info) | completed | **false** |
| 2 | `camp_example_02` | **bugbounty** | `example.com` | 8 (1 high **exploited**, 1 med, 4 low, 2 info) | completed | **false** |
| 3 | `camp_example_03` | **bugbounty** | `merchant.example.com` | 5 (1 med, 4 low) | completed | **false** |

All three share the same domain family (`example.com`) and were produced within
~45 minutes. "Recomputed complete" uses the hardened coverage oracle described
below; the stored historical snapshots were intentionally **not rewritten** so
the original deliverables stay auditable.

---

## 1. What is already correct (do not regress)

- **Mode → RoE/ceiling** is correct: pentest `exploited` / no post-exploitation;
  bugbounty `post_exploited` / bounded post-exploitation.
- **Mode → methodology/report label** is correct: pentest includes
  OWASP WSTG/ASVS/PTES/NIST/ISO; bugbounty uses OWASP Top 10/API Top 10/CWE/CVSS;
  report titles are "Penetration Test Report" vs "Bug Bounty Assessment Report".
- **E1 evidence gate** works: the high bugbounty finding carries a real raw
  request/response and was accepted as `exploited`; the pentest CVE was
  downgraded to `suspected` because its evidence was a 401 handler, not data
  access.
- **Cross-run memory exists**: the later pentest campaign received the earlier
  bugbounty high finding in `prior_intel` (endpoint `/dashboard`).

## 2. Mode comparison — pentest vs bug bounty

| Dimension | Pentest `camp_example_01` | Bug bounty `camp_example_02` | Verdict |
|---|---|---|---|
| Ceiling / RoE | exploited, no post-ex | post_exploited, bounded | correct |
| Findings | 12; 0 exploited; 1 suspected | 8; 1 high **exploited** | mode difference is legitimate, but see cross-run gap |
| Coverage | memory finding gap + depth gap | surface gap (6/8 classes, 8/10 endpoints) + depth gap | both incomplete |
| Prior high re-test | tested `/api/users`, not prior `/dashboard` | produced the high at `/dashboard` | **inconsistency** |
| Model pin | none (adaptive default) | `Deepseek/deepseek-flash` | capability asymmetry |
| Duration | 1200 s | 1740 s | expected, but report said N/A |
| Report file | `pentest_report_*` | `pentest_report_*` | **filename mismatch** |
| Project | "Client Bug Bounty Assessment" | same project | **mode-specific name for a shared target** |
| Blackboard | facts only; 0 intents | facts only; 0 intents | coordination layer unused |

**Key mode inconsistency:** the bugbounty run proved CVE-2025-29927 on
`merchant.example.com/dashboard` (200 RSC payloads, high/exploited). The later
pentest run had that finding in `prior_intel`, tested a *different* route
(`/api/users`, 401), and reported the same CVE as low/suspected. The pentest
report risk became MEDIUM while the bugbounty report (same target, same day) was
HIGH. This is a cross-run memory gap, not a legitimate mode difference: the
exploitation ceiling changes what you may *do*, not whether a prior exploited
endpoint exists.

## 2a. Redteam mode — 3 historical campaigns

Redteam is the deepest mode (`ceiling=cleaned_up`, post-exploitation and bounded
canary exfil authorized, cleanup required). The repository has three redteam
campaigns, all completed before the hardening below:

| Campaign | Target | Findings | Exploited | Post-ex | Cleanup | Chains | Complete | Duration |
|---|---|---|---|---|---|---|---|---|
| `camp_example_04` | `target-a.example` | 3 (2 low, 1 info) | 0 | 0 | 0 | 0 | false | 1100 s |
| `camp_example_05` | `target-b.example` | 1 low | 0 | 0 | 0 | 0 | false | 400 s |
| `camp_example_06` | `target-c.example` | 2 low (1 suspected) | 0 | 0 | 0 | 0 | false | 600 s |

Common redteam outcome: **no validated exploitation, no kill chain, no
post-exploitation, no cleanup**, yet all three were finalized (one as
`partial`, two as `completed`). `target-a.example` did record a legitimate sandbox
merchant session + test API key and explored the authenticated API, but that is
not a compromise and no exploited/chain objective was achieved. Reports were
mode-correct (Red Team Engagement Report, MITRE ATT&CK/TIBER-EU/Cyber Kill
Chain) but described a LOW/MEDIUM-hardening assessment, not a red-team result.

Redteam-specific gaps:

| # | Gap | Evidence | Reference | Status |
|---|---|---|---|---|
| R1 | No exploitation / foothold / chain required to complete | all 3 redteam campaigns | ceiling `cleaned_up`; TIBER-EU/Cyber Kill Chain | **Fixed** (`redteam_gaps`: no exploitation, no chain; finalize gate) |
| R2 | No cleanup requirement enforcement | no `post_exploited`/`cleaned_up`; RoE `require_cleanup=true` | redteam RoE | **Fixed** (post-exploitation without `cleaned_up` → cleanup gap; report section) |
| R3 | `destructive_actions` said `forbidden` while notes said written authorization | all redteam RoE | `conf/agents/redteam.md` | **Fixed** (`requires_explicit_written_authorization` for redteam) |
| R4 | Report management summary said MEDIUM when overall risk was LOW | target-a report | report consistency | **Fixed** (posture derived from overall risk; redteam objective note) |
| R5 | Redteam report had no objective/cleanup evidence section | all redteam reports | report deliverable | **Fixed** (Red Team Objective & Cleanup: exploited/post/cleanup, chains, footholds, verdict) |
| R6 | Redteam completion did not require scope/RoE persistence | prompts only `MODE`/`FOCUS`/`MODEL` | redteam RoE; PTES/TIBER-EU | **Recommended** (scope persistence/host validation) |
| R7 | Short runs (400–1100 s) with a flash model; full kill chain unlikely | all 3 | PGRS E4 / mode depth | **Recommended** (redteam model/time policy) |
| R8 | Blackboard unused (0 intents) | all 3 | `docs/blackboard.md` | **Mitigated** (`next_moves` auto-seed; verify next live run) |

**Important:** a redteam run can legitimately end with no exploitable path on a
hardened target, but it must say so explicitly. The new `redteam_gaps` +
`force_finalize` + `force_reason` flow makes the outcome an honest
`partial/coverage-incomplete` or a documented forced close; it no longer
silently labels a recon-only run as a completed red team engagement.

## 2b. Post-fix campaign audit — 8 Dec 2026

Four pentest campaigns ran after the hardening:

| Campaign | Findings | Exploited | Status | Agents | Blackboard | Complete | Report duration |
|---|---|---|---|---|---|---|---|
| `camp_example_07` | 14 | 2 (1 critical + 1 medium) | **completed** | 7 (`nodejs`, `infrastructure`, `graphql`, `aws`, `golang`, `go-gin`, `verifier`) | 5 intents | true (after 2 fixes below) | `15m 0s` |
| `camp_example_08` | 12 | 0 | **partial** | 3 (`nodejs`, `go`, `graphql`) | 5 intents | false (prior critical not replayed) | `18m 0s` |
| `camp_example_09` | 12 | 1 critical | **completed** (backfilled) | 2 (`nodejs`, `nextjs`) | 5 intents | true | `43m 20s` |
| `camp_example_10` | 19 | 1 medium | **completed** (backfilled) | 4 | 10 intents | true | `1h 13m` |

Confirmed working changes:

- incomplete coverage now persists as `partial`, not `completed`;
- `agents_dispatched` is populated from `discovered_by_agent`;
- `next_moves` auto-seeded 5/10 blackboard intents;
- target technologies/ports are host-aware (8 hosts on `example.com`);
- report duration is patched from the final campaign duration.

### Why the latest run "lost" the critical (root cause, fixed)

`camp_example_08` did not miss the tech: it re-tested
`merchant.example.com/dashboard` with `x-middleware-subrequest` only, got the
middleware-bypassed HTML page, and rated it **low/suspected** because the
downstream APIs answered 401. The prior exploited PoC used a different recipe
(`RSC: 1` + `?_rsc=`). Three defects turned that into a silent downgrade:

1. **Cross-run memory closed on endpoint + `confirmed`, ignoring the recipe.**
   Any same-endpoint `confirmed` finding counted as re-verification, so a plain
   page fetch could "close" a prior data-access exploit. Now a prior
   `exploited` finding is only closed by replaying its distinctive
   headers/query (`_recipe_replayed`); otherwise it persists in
   `memory_finding_gaps` with `recipe_replayed=false` and `missing_recipe`.
2. **Weaker duplicates could overwrite stronger stored findings.** A later
   low/suspected push could replace a high/confirmed record. Now the store keeps
   the stronger record unless the writer is a `verifier`/`tester` or supplies
   `verification_of`.
3. **Endpoint annotations split dedupe.** Values like
   `https://host/dashboard (and /api/users, ...)` were treated as a different
   endpoint, and the same CVE under `auth_bypass` vs `access_control_bypass`
   could bypass dedupe. Endpoints are normalized to the first concrete
   URL/path; the same normalized title on the same endpoint dedupes across
   category aliases.

The gap is now a **top-priority `reverify_prior` dispatch directive** (priority
1) in `dashboard_next_moves`, and the report renders a "Prior High/Critical
Findings (cross-run)" checklist plus the completeness verdict. The agent prompts
(pentest, bugbounty, redteam, planner) now state that a prior high/critical or
`exploited` finding must be re-tested with its exact stored
`raw_request`/`evidence_commands`/`payloads`, and that a weaker route is a new
test, not re-verification.

### Post-fix validation (`camp_example_07`): recipe worked, two new defects fixed

The 12:11 campaign is the first run that used the new replay rule. It replayed
the exact `RSC: 1` + `x-middleware-subrequest` recipe and **returned live
merchant POS data** (5 invoices, cashier names, outlet, role), so the prior
critical was genuinely re-exploited this run. Two defects still showed up:

1. **Severity regression.** The agent recorded the re-exploited CVE as
   `high`/CVSS 7.5 even though it disclosed live transaction/PII data and the
   same root cause was a prior `critical`. Added a **cross-run severity floor**:
   if the same root cause was a prior critical and is re-exploited, severity is
   raised back to `critical`; a deliberate downgrade requires an explicit
   `severity_override_reason`. CVSS stays vector-derived; the gate warning is
   stored on the finding.
2. **`not_exploitable` still counted as a depth gap.** The two CORS findings had
   `exploitation_verdict=not_exploitable`, but `depth_gaps` only checked
   category+status, so every campaign with a documented CORS negative ended
   `partial` forever. Depth gaps now skip documented not-exploitable/hygiene
   results, and the same documented negatives are no longer counted as chain
   primitives (which previously produced false `chain_gaps` in bugbounty runs).

3. **Breadth credit ignored the evidence body/headers.** A finding on
   `api-mwp` whose description said "Go validator / Gin framework", or a
   response with `server: nginx`, did not credit `go-gin`/`nginx` because only
   category/title/endpoint were scanned. Breadth credit now includes the
   description, explanation, response headers and proof logs of
   **evidence-backed** findings. This removes false breadth gaps (it is not a
   free pass: the surface floor still requires distinct evidence-backed vuln
   classes and endpoints).

After the backfill (findings/raw evidence untouched; only severity +
qualification note + derived stats/coverage/report): `critical=1`, overall risk
`CRITICAL`, `complete=true`, status `completed`, report `15m 0s`. The same
coverage-credit fix backfilled `camp_example_09` (critical, `complete=true`,
`43m 20s`) and `camp_example_10` (medium, `complete=true`, `1h 13m`). `camp_example_08`
remains `partial` on purpose: its only remaining gap is the real one — the
prior critical was not replayed in that run.

Remaining in these snapshots:

- project name is still the historical "Client Bug Bounty Assessment" for a
  pentest project (custom names are intentionally not overwritten);
- blackboard intents remain `proposed` (the orchestrator did not claim/finish
  them);
- `coverage_pct` is breadth-only (`100%` of discovered planes) while
  `complete=false` because depth/memory gaps remain; the UI now labels it
  "breadth only" and shows a separate prior-high/critical gap row;
- agent placeholders in **legacy** evidence/reports remain until re-captured
  (new `push_finding` rejects them; see
  [redaction-user-visibility.md](redaction-user-visibility.md)).

Tests: 44 passing (including evidence-placeholder rejection, prior-exploited
recipe replay, cross-run critical severity floor, not-exploitable depth-gap and
chain-primitive suppression, evidence-header breadth credit, weaker-duplicate
protection, endpoint normalization, redteam objective gaps, and report
duration/filename).

## 3. Domain comparison — `example.com` vs `merchant.example.com`

### `example.com` (apex, two campaigns)

- Discovery reached ~55 subdomains in the pentest and ~90 discovered/~29 live in
  the bugbounty; findings span `merchant`, `mms-proxy`, `partner`, `gitlab`,
  `api-dev`, `api-mwp`, `payment`, `cms-web`.
- The launch prompt carried **only** `MODE=...` (plus `MODEL` in the bugbounty
  run). No `PROGRAM`, `TARGETS`, `OUT`, or `SCOPE` was persisted. The report
  narrative says "in-scope *.example.com", but the authorization boundary is not
  recorded in campaign data or document control.
- Target metadata is weak: `technologies=[]` for both campaigns, and `ports`
  contains three 443 entries with different versions (`app-router`,
  `1.4.0rc2`, empty) merged onto the apex without a host field.

### `merchant.example.com` (SPA + Go API)

- Target technologies are correct (React SPA, Go/Gin REST API, nginx), but the
  coverage oracle initially discovered **zero planes** because it ignored the
  `technology` field on service nodes and had no React/Go/nginx plane keywords.
  That disabled the web enumeration floor and let a 5-finding run close.
- Findings and the app backend live on `api.example.com` (a sibling host),
  while the campaign target is `merchant.example.com`. This may be perfectly
  in scope (the SPA calls that API), but without a persisted scope declaration
  the dashboard/report cannot prove it.
- Two CORS findings were stored for the same endpoint: categories `cors` and
  `cors_misconfiguration`, because the dedupe key used the raw category.
- The `planes_discovered=[]` result also meant `surface_gaps={}` even though the
  SPA/API had only 4 distinct classes and 4 endpoints, far below the floor.

## 4. Gap matrix

| # | Gap | Severity | Evidence | Reference | Status |
|---|---|---|---|---|---|
| G1 | Prior high/exploited finding not re-verified at the same endpoint; later run silently downgrades the same CVE | **High** | pentest `camp_example_01` vs bugbounty `camp_example_02` | PGRS E1/E2; cross-run memory in `docs/full.md` | **Fixed** (memory finding gap + finalize gate + report section) |
| G2 | `complete=false` but stored status `completed`; `coverage_pct=100` | **High** | all 3 campaigns | PGRS E2 No-Premature-Finalise | **Fixed** (status becomes `partial` + `coverage_incomplete`; force reason recorded) |
| G3 | SPA/API/nginx planes invisible; web floor bypassed | **High** | merchant `camp_example_03` | E2 coverage oracle; OWASP WSTG/API Top 10 | **Fixed** (technology-aware planes + host-aware credit + new planes) |
| G4 | Force finalize silently bypasses surface gaps | **High** | bugbounty `camp_example_02` used `force_finalize=true` | PGRS E2 governance | **Fixed** (forced close recorded + partial status; `force_reason` tool field) |
| G5 | Effective scope not persisted; subdomains/sibling API implicit | **High** | all 3 prompts only `MODE` | `conf/agents` SCOPE/TARGETS/OUT hard boundary; PTES/OWASP | **Recommended** (campaign scope + report scope + host validation) |
| G6 | Target/domain metadata inconsistent; subdomain ports merged onto apex; service technology ignored | Medium | example `technologies=[]`; 3×443; merchant tech | `docs/full.md` attack-surface modeling | **Fixed** (service tech sync + host-aware port merge) |
| G7 | Duplicate CORS findings (`cors` vs `cors_misconfiguration`) | Medium | merchant `camp_example_03` | E1 idempotent projection | **Fixed** (canonical categories in dedupe/coverage) |
| G8 | Report duration `N/A` despite 1200/1740/2100 s | Medium | all reports | report document control | **Fixed** (derive from start + patch preserved report) |
| G9 | Bug-bounty reports named `pentest_report_*` | Low | campaigns 2 and 3 | report/UI consistency | **Fixed** (mode-aware prefix) |
| G10 | Project name is mode-specific ("Client Bug Bounty Assessment") for a pentest; default "Batitong Assessment" elsewhere | Medium | campaigns 1 and 3 | 1 project = 1 target | **Partially fixed** (placeholder → `<target> Assessment`; existing custom names preserved) |
| G11 | `agents_dispatched` empty / no specialist attribution, though findings have `discovered_by_agent` | Medium | all 3 | multi-agent observability | **Fixed** (roll findings' agent into campaign dispatch ledger) |
| G12 | Blackboard intents/hints 0; Phase 2A unused | Medium | all 3 | `docs/blackboard.md`; Cairn facts/intents | **Fixed for live runs** (`next_moves` auto-seeds deduped intents) |
| G13 | Pentest ran without a pinned capable model; underperformed vs bugbounty on the same target | Medium | `flags={'MODE':'pentest'}` vs `deepseek-flash` | PGRS E4 adaptive routing | **Recommended** (mode-aware model policy/preflight) |
| G14 | `coverage_pct` is breadth-only; 100% with open depth/surface gaps | Medium | all 3 | E2 reporting | **Mitigated** (report says "breadth"; status partial); UI should show `complete` prominently |

## 5. Implemented fixes (code)

All in `mcp/api/live_push.py` unless noted:

- **Coverage**: `_planes_from_infra` includes `technology`/`host`; new
  `react-spa`, `go-gin`, `nginx` planes; web floor includes them; evidence-backed
  findings credit the planes of their host.
- **Memory finding gate**: `compute_coverage.memory_finding_gaps` flags prior
  high/critical findings with no same-endpoint re-verification; finalize blocks
  and the report lists them.
- **Status/force audit**: incomplete coverage finalizes as `partial` with
  `coverage_incomplete`; `force_finalize` + `force_reason` are recorded
  (`dashboard_finalize_campaign` gained `force_reason`).
- **Dedupe**: `_canonical_category` (`cors` → `cors_misconfiguration`, etc.)
  applied to dedupe, coverage, and stored category.
- **Target metadata**: service-node `technology` syncs into target
  technologies; port entries are host-aware and deduped by
  host+port+protocol+service.
- **Report**: duration derived from campaign start when omitted and patched into
  preserved reports; mode-aware filename (`bugbounty_report_*`, etc.).
- **Project naming**: placeholder/default project names become
  `<target> Assessment`; custom names are never overwritten.
- **Attribution**: `discovered_by_agent` updates `agents_dispatched` and
  `cascade_depth`.
- **Blackboard**: `next_moves` auto-seeds deduped intents for live campaigns
  (bounded 8), so the work graph populates even if the orchestrator forgets the
  explicit seed tool.

Also for redteam:
- `compute_coverage.redteam_gaps` requires a validated exploitation/foothold, a
  kill chain, and (after post-exploitation) cleanup; the finalize gate blocks
  finalization until closed or force-finalized with a recorded reason.
- The report adds a **Red Team Objective & Cleanup** section and derives the
  management posture from the actual overall risk (no more "LOW risk → MEDIUM
  posture" contradiction).
- Redteam RoE now says `requires_explicit_written_authorization` for destructive
  actions, matching the redteam prompt.

Tests: `mcp/tests/test_coverage_gaps.py` plus the existing suite = **44
passing**. The new tests cover SPA/API/nginx plane discovery, host-aware credit,
prior-high re-verification, category dedupe, host-aware ports/service tech,
duration formatting, redteam objective/chain gaps, redteam RoE semantics, and
agent-side evidence-placeholder rejection.

## 6. Recommended next steps (not yet enforced)

1. **Persist scope (G5).** Add `scope`, `targets`, `out_of_scope` to
   `dashboard_init_campaign`/campaign JSON, pass them from `PROGRAM/TARGETS/OUT/
   SCOPE` flags, render a "Scope" section in the report, and validate finding
   endpoint hosts against the allowlist. Default bugbounty to `SCOPE=host` unless
   the operator declares a wildcard; never expand by inference.
2. **Mode-aware model policy (G13).** A pentest with prior high/critical findings
   should not run on a weak adaptive default. Prefer the history-best capable
   model (or inherit the prior campaign's model) and warn when a pinned model is
   high-latency/unsupported for tool calling.
3. **Force-finalize governance (G4).** Treat `force_finalize=true` with open
   gaps as requiring `force_reason`; show "forced close" and the unresolved gaps
   in the UI/report. The engine now records it, but the tool should require the
   reason.
4. **UI completeness (G2/G14).** Show `coverage.exampleplete` / `partial` prominently,
   not just `coverage_pct`; label the percentage as breadth. Existing three
   reports already say "INCOMPLETE"; the campaign header should agree.
5. **Historical backfill.** Recompute coverage/status for the three snapshots
   with a dry-run-first script; regenerate reports only if the operator accepts a
   new "Report Generated" timestamp. The current historical files were left
   untouched.
6. **Blackboard verification (G12).** On the next live campaign, confirm
   `next_moves` created intents, the orchestrator claimed/finished them, and the
   Blackboard tab shows leases. The prompt still needs to be followed for
   claim/finish; auto-seed only populates the queue.

## 7. References

- PGRS invariants E1 (evidence gate) / E2 (coverage/finalization) — `README.md`,
  `docs/full.md` §IV, `docs/mcp.md`.
- Cross-run target memory and typed attack graph — `docs/full.md`, `docs/mcp.md`
  §4.6.
- Blackboard facts/intents/hints and lease fencing — `docs/blackboard.md`.
- Scope/RoE grammar (`PROGRAM`, `TARGETS`, `OUT`, `SCOPE`, mode ceiling) —
  `conf/agents/pentest.md`, `conf/agents/bugbounty.md`,
  `conf/orchestrator-src/orchestrator-core.md`.
- OWASP WSTG v4.2 / OWASP Top 10 / OWASP API Top 10, PTES, NIST SP 800-115,
  MITRE ATT&CK, ISO/IEC 27001:2022 — the methodology sets already embedded in the
  mode prompts and report generator.
