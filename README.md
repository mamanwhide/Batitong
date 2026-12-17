<div align="center">

<img src="frontend/public/batitong-logo.svg" alt="Batitong Logo" width="260" />

**Open-Source Reference Implementation of the Proof-Gated Reliability Scaffold (PGRS)**

[![DOI: 10.32604/jcs.2026.092226](https://img.shields.io/badge/DOI-10.32604%2Fjcs.2026.092226-blue.svg)](https://doi.org/10.32604/jcs.2026.092226)
[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](LICENSE)
[![OpenCode: v1.18.35](https://img.shields.io/badge/OpenCode-v1.18.35-00e5ff.svg)](Dockerfile.opencode)
[![Validate](https://github.com/mamanwhide/Batitong/actions/workflows/validate.yml/badge.svg)](https://github.com/mamanwhide/Batitong/actions/workflows/validate.yml)
[![Release](https://img.shields.io/github/v/release/mamanwhide/Batitong?label=release)](https://github.com/mamanwhide/Batitong/releases)
[![GitHub stars](https://img.shields.io/github/stars/mamanwhide/Batitong.svg?style=social&label=Star)](https://github.com/mamanwhide/Batitong)

[Full Documentation](docs/full.md) · [MCP Boundary](docs/mcp.md) · [Documentation Index](docs/README.md) · [License](LICENSE)

</div>

---

## What is Batitong?

**Batitong** is the open-source reference implementation of the **Proof-Gated Reliability Scaffold (PGRS)** architectural pattern published in the *Journal of Cyber Security* (Tech Science Press, Article `TSP_JCS_92226`):

> **Wahid, A. R.** (2026). *An Architectural Pattern for Efficient Offensive Security on Stochastic Substrates*. **Journal of Cyber Security**. DOI: [https://doi.org/10.32604/jcs.2026.092226](https://doi.org/10.32604/jcs.2026.092226)

Autonomous LLM offensive-security agents commonly depend on costly proprietary models and unchecked model self-reports. **PGRS** decouples operational trustworthiness from raw model capability by wrapping a zero-cost stochastic LLM executor (**OpenCode `v1.18.35`**) strictly behind a **Total-Mediation Model Context Protocol (MCP) Boundary** ($\mu$) governed by six core deterministic controls ($E_1$–$E_6$, extended to $E_1$–$E_9$ in the controlled ablation harness [`mcp/api/ablation.py`](mcp/api/ablation.py)):

| Element | Formal Invariant | Deterministic Implementation | Guarantee |
|---|---|---|---|
| **$\mu$ Boundary** | Total Mediation | [`mcp/src/server.py`](mcp/src/server.py) (`@mcp.tool` gateways) | Zero direct shell, filesystem, or container access by the LLM executor; every effect transits MCP. |
| **$E_1$ Evidence Gate** | No-Upgrade ($\rho(V(f)) \le \rho(s_c(f))$) | [`mcp/api/live_push.py`](mcp/api/live_push.py) (`_qualify_finding`, 11 monotone rules) | Monotone, idempotent status/severity projection over `suspected ≺ confirmed ≺ exploited ≺ post_exploited ≺ cleaned_up`. Corrected `42/897` (`4.7%`) model over-claims across 112 campaigns without discarding a single valid PoC. |
| **$E_2$ Coverage Oracle** | No-Premature-Finalise | [`mcp/api/live_push.py`](mcp/api/live_push.py) (`compute_coverage`, `finalize_campaign`) | Blocks campaign closure while any of six gap classes (`breadth_gaps`, `memory_breadth`, `depth_gaps`, `chain_gaps`, `exploitation_gaps`, `surface_gaps`) remain open. |
| **$E_3$ MoA Adjudication** | Tool-Free Adjudicator | [`mcp/api/moa.py`](mcp/api/moa.py) (`consult`) + `oracle` agent | Parallel $N \in \{2, 3\}$ distinct free-model proposers + empirically strongest aggregator running under `permission: {"*": "deny"}` (`mcp: []`). |
| **$E_4$ Adaptive Routing** | Gated-Credit | [`mcp/api/live_push.py`](mcp/api/live_push.py) (`record_model_outcome`, `best_model_for_scopes`) | Status-weighted per-plane scoring ($w \in \{0.3, 2.0, 3.0, 3.5\}$, cap $12.0$, `_MIN_ROUTE_RUNS = 2`) over post-$E_1$ findings (`model_stats.json`). |
| **$E_5$ Resilience Watchdog** | Liveness & Containment | [`mcp/api/http_server.py`](mcp/api/http_server.py) | 4-envelope failure detection (die-early $\le 4500\text{ B}$, crash-tail $1600\text{ B}$, early stall, mid-run hang), single-live-campaign supersede, and true session resume. |
| **$E_6$ Self-Improvement** | No-Contamination | [`mcp/api/live_push.py`](mcp/api/live_push.py) (`record_lesson`, `synthesize_skills`) | Evidence-gated lesson mining and deterministic, LLM-free `SKILL.md` synthesis (`MERGE` / `CREATE learned-*` / `GENERIC`) with forbidden-term filtering and staleness rotation. |

> **JCS Paper Baseline vs. Expanded Repository Catalog:** In `TSP_JCS_92226`, the frozen evaluation snapshot comprised **32 agents** (3 mode orchestrators, 5 functional roles, 24 specialists), **103 skills**, **38 MCP tools**, and controls **$E_1$–$E_6$**. This repository preserves all PGRS invariants (`42/42` static checks verified by `Research/audit_novelty.py`) while expanding the operational catalog to **64 configured agents**, **105 core skills** (plus auto-synthesized `learned-*` skills), **43 MCP tools**, and **$E_1$–$E_9$** ablation switches.

![PGRS Architecture pattern — architectural pattern that decouples the trustworthiness of results from the model capabilities, (Batitong) is an open-source reference implementation](docs/pics/PGRS-architecture.png)

---

## Platform Capabilities

- **Source-backed InternalAllTheThings resources.** Seven loadable skills cover
  methodology, cloud (including IBM), containers/databases/DevOps, AD and red-team
  control review, with explicit evidence requirements and version caveats. All 18
  requested source paths are mapped; category 404s and unreviewed child topics are
  documented. See [IATT source review ledger](docs/iatt-source-review-status.md).
- **Attack composition and next-move engine.** The server now detects where separate
  findings and obtained footholds **compose** into a larger attack path, and turns open
  exploitation gaps into concrete, budget-bounded **dispatch directives** (which specialist
  to re-dispatch, what objective, which foothold to pivot from). `dashboard_next_moves`
  surfaces the ranked to-do list and `dashboard_replan` returns a live attack-graph
  briefing, so isolated findings are driven into end-to-end kill chains instead of stalling.
- **Typed attack-graph.** `dashboard_attack_graph` returns an explicit, typed directed
  graph — asset → finding → foothold → objective — that shows which paths actually reach the
  objective, which findings are dead ends, and where a chain can still be closed.
- **Function-based model rotation.** Reasoning-heavy roles (planner, verifier, oracle,
  curator, orchestrators) and fast execution specialists can be routed to different models,
  learned adaptively from measured history rather than hardcoded names, and gated off by
  default so the free-model baseline is unchanged.
- **Evaluator–optimizer re-attempt loop.** When the Exploitation-Verification Gate
  downgrades a claim because a *closeable* evidence gap is missing (no objective artifact,
  no post-auth proof, an unreachable target), the agent receives one precise, budget-bounded
  directive to capture the missing proof and re-push — a near-miss is driven to a real proof
  of concept instead of being dropped, and the loop provably terminates.
- **In-scope credential synthesis.** For authorized engagements, a bounded wordlist is
  synthesized from harvested target patterns (CeWL / pydictor / Mentalist style) with a
  scope-gated spray **plan** for the RCE → harvest → lateral-movement pivot. It is disabled
  by default, refuses out-of-scope hosts, and never sprays automatically.
- **Feedback-loop-debt diagnostic.** A read-only metric quantifies when the adaptive
  model-routing and lesson-mining loops risk **entrenching** a local optimum (routing
  concentration, exploration deficit, staleness), with concrete recommendations to restore
  exploration; exposed via `dashboard_feedback_debt`.
- **Ablatable reliability scaffold (E1–E9).** The deterministic controls behind the platform
  — evidence gate, coverage gate, Mixture-of-Agents, adaptive routing, resilience watchdog,
  lesson mining, evaluator-optimizer, composition advisor, and active-mandate dispatch — are
  each independently toggleable via `BATITONG_ABLATE` for controlled A/B measurement; all on
  by default.
- **Per-campaign device mirror.** When an Android device is attached over ADB during a
  live engagement, a **Device Mirror** tab appears directly in the campaign view for
  real-time screen mirroring and multi-device auto-mirror, so mobile campaigns can be
  driven without leaving the campaign context.
- **Findings analytics.** The Findings view gained a modern analytics row, a severity
  radial/polar breakdown, a category radar, and an open-vs-exploited exploitation
  pyramid, and the Campaigns overview surfaces a portfolio-wide severity distribution.
- **Single-host scope lock.** A new `SCOPE=host` flag collapses the engagement to one
  exact host: the orchestrator skips subdomain enumeration and deep-maps only that host
  (depth over breadth), logging sibling assets instead of probing them.
- **Multi-model reasoning (Mixture-of-Agents).** Borderline security decisions, is a
  finding a true positive, is a path really exploitable, can be escalated to a panel of
  independent free models. Several proposers answer the same question in parallel and a
  single aggregator reconciles them into one calibrated verdict with a confidence label.
  The panel runs on a tool-free `oracle` agent, so a consult can never touch the campaign
  lifecycle.
- **Adaptive model routing.** The platform records which model produced the best outcomes
  on each technology plane and routes future launches to the historically strongest free
  model for the target, surfaced in a **Model Routing** panel in the console.
- **Model resilience and fallback.** A background watchdog detects a model that dies,
  returns nothing, stalls early, or hangs mid-engagement, then transparently fails over
  to the next model. A pinned premium model is granted one self-retry before the
  watchdog demotes it to a free fallback, so a single transient hiccup (a queue-full or
  overloaded response) does not immediately drop the run to a weaker model. A launch
  always resolves to exactly one live campaign, a fallback retires the superseded run
  instead of leaving duplicate live campaigns.
- **Self-improving knowledge cycle.** Verified findings are distilled into evidence-gated
  lessons, each tagged with a validated vulnerability category. Recurring lessons are
  synthesized into live skill knowledge, merged into the matching technique skill or
  promoted into a new one, and recalled on the next technology-focused launch. Stale
  knowledge rotates out so the base tracks the current environment.
- **Report-depth gates.** A finding claiming a bypass must prove a post-authentication
  artifact (a rejected login is not a bypass); every exploitable finding or named CVE
  must be driven to a proof of concept or explicitly recorded as not exploitable with a
  reason; a coverage oracle blocks finalization while breadth, depth, chain, or
  exploitation gaps remain open.
- **Engagement modes.** A single `MODE` parameter (`pentest` · `redteam` · `bugbounty`)
  drives the Rules of Engagement, the exploitation ceiling, post-exploitation
  authorization, and report framing, instead of separate code paths.
- **Mode-adaptive professional report.** The client report adapts to the mode: a red-team
  run gets an Attack Narrative and Kill-Chain timeline, a Post-Exploitation and Collected
  Evidence section, and a MITRE ATT&CK coverage matrix; a bug-bounty run leads
  impact-first; a pentest run keeps the findings-centric layout.
- **Evidence pipeline and tab.** Screenshots and redacted extraction proof are stored per
  campaign, served over an authenticated endpoint, and shown in a per-campaign
  **Evidence** tab, each artifact cross-linked to its source finding.
- **Functional role agents.** Alongside the technology specialists, constant role agents
  run an independent **verifier** (evidence-gated uphold/downgrade/reject), a read-only
  **planner** (attack tree and coverage), a **curator** (self-improvement), and a
  tool-free **oracle** (multi-model adjudication).

---

## Motivation

Manual offsec has well-known operational constraints:

- **Time.** A thorough engagement typically takes days to weeks.
- **Cost.** Specialist consultants are expensive and in limited supply.
- **Consistency.** Coverage and quality vary with the individual tester.
- **Scalability.** Throughput is bounded by available human resources.

Batitong addresses these constraints through automation:

- **Autonomous workflow.** Agents carry out reconnaissance, exploitation attempts, and
  reporting end-to-end with minimal human intervention.
- **Controlled execution.** The model never invokes tools directly. All actions are
  routed through the MCP interface, which defines and enforces what can run.
- **Pipeline integration.** Assessments can be triggered after a build to surface
  critical issues before they reach production.
- **Comprehensive tooling.** The container image bundles 50+ security tools (including
  Nuclei, NetExec, BloodHound, sqlmap, Naabu, httpx, and ffuf).
- **Adaptive, multi-agent methodology.** 64 specialist agents target web applications,
  mobile applications, Active Directory, Kubernetes, cloud (AWS, Azure, GCP),
  CI/CD (GitHub Actions, GitLab CI, Jenkins), databases, IoT firmware, identity
  providers, network infrastructure, and common CMS platforms.
- **Automated reporting.** Findings are compiled into structured, evidence-based
  reports.

Typical users include internal security teams, DevSecOps engineers, bug bounty
researchers, and educators.

---

## Quick Start

### Prerequisites

- Docker and Docker Compose v2
- **No external API key required by default** — the worker runs **OpenCode `v1.18.35`** on built-in zero-cost models (`opencode/*`).
- *(Optional)* Local LLM via **Ollama** (`--profile local-llm`, reachable at `http://127.0.0.1:11434/v1`) or an external OpenAI-compatible API key configured directly from the **Web UI Launch Form**.

> GPU configuration, NVIDIA driver troubleshooting, and advanced environment setup are
> documented in the [Full Documentation, GPU Troubleshooting](docs/full.md#ii2-batitong--gpu-troubleshooting-guide-official).

### Installation

**1. Clone the repository**

```bash
git clone https://github.com/mamanwhide/Batitong.git
cd Batitong
cp -n .env.example .env   # set DASHBOARD_PASSWORD for the Mission Control UI
```

**2. Build and launch the full stack (Zero-Cost OpenCode `v1.18.35` default)**

```bash
docker compose up -d --build
```

This single command builds and starts all four core containers:
- `batitong` — Ubuntu/Kali-grade offensive toolbox (`network_mode: host`, `nmap` fail-loud gated, `naabu`, `httpx`, `katana`, `ffuf`, `nuclei`, `sqlmap`, `impacket`, `netexec`, `frida`, `jadx`, `apktool`, `hashcat`, `john`).
- `opencode` — **OpenCode `v1.18.35`** LLM executor + embedded Batitong FastMCP server (`network_mode: host`).
- `batitong-web-api` — FastAPI gateway (`/api/v1/*`, $E_5$ watchdog, SSE/WebSocket streams).
- `batitong-web-ui` — React/Nginx Mission Control UI (`http://127.0.0.1:8080`, loopback-only by default).

*(Optional)* Use `./install.sh` (or `./install.sh --init`) to switch between the default zero-cost OpenCode runtime and **Local LLM / Ollama** (`docker compose --profile local-llm up -d`). To connect an external API-key provider, open `http://127.0.0.1:8080` → **Launch** → **Model Providers (bring your own API key)**.

> For environment-variable details and local-model setup, see the
> [Full Documentation, Environment Variables](docs/full.md#ii3-configuration-of-environment-variables).

**3. Run your first assessment**

```bash
./batitong.sh "TARGET: example.com MODE=pentest"
```

**4. Monitor in real time**

```bash
./batitong.sh --log <session_id>
```

> Real-time session logs display every command executed by the MCP server. See the
> [Full Documentation, Session Logs](docs/full.md#ii7e-step-1--start-an-assessment).

---

## How It Works

Batitong orchestrates an assessment aligned with the ISO 27001, NIST SP 800-115, and
MITRE ATT&CK methodologies. A single `MODE` parameter selects the engagement discipline;
the platform then runs a **plan → execute → verify → report** lifecycle, phase by phase.

### Assessment Lifecycle (per phase)

| Phase | Stage | What happens |
|---|---|---|
| **0** | Initialize | `dashboard_init_campaign` opens the campaign and seeds **cross-run memory**, planes, technology versions, and proven findings from earlier assessments of the same target. |
| **0.5** | Plan | The read-only **planner** builds an attack tree (plane → hypothesis → technique family → specialist/skill) with an explicit coverage stop-condition. Advisory, it never blocks or caps the offense. |
| **1** | Recon & fingerprint | Enumerate ports, services, protocols, and the technology stack; push nodes to the infrastructure graph. Every discovered plane becomes a mandatory branch. |
| **2** | Dispatch | A signal matrix maps fingerprints to specialist agents (WordPress, Active Directory, GraphQL, Kubernetes, …), dispatched in parallel across hybrid stacks. |
| **3** | Engineer & test | Each specialist crafts payloads and runs **real tools via MCP** inside the toolbox container, reacting to output in an adaptive loop. |
| **4** | Exploit to ceiling | Confirmed, exploitable findings are driven to the mode's **exploitation ceiling**, safe proof, bounded post-exploitation, or a full kill chain, using canary/marker data only. |
| **5** | Verify | An **independent verifier** re-examines each confirmed/exploited finding against its evidence and **upholds, downgrades, or rejects** it; severity and CVSS are reconciled server-side. A borderline call can be escalated to the **Mixture-of-Agents** consult. |
| **6** | Coverage gate | A deterministic **coverage oracle** reports breadth, depth, chain, and exploitation gaps; open gaps must be closed before the campaign can finalize. |
| **7** | Report & learn | A structured, mode-adaptive report is produced; the **curator** distills evidence-backed lessons, recurring lessons are **synthesized into skills**, and the model that produced the run is credited to **adaptive routing** for next time. |

### Engagement Modes

One parameter (`MODE=pentest|redteam|bugbounty`) sets the Rules of Engagement and the
report framing, there is no separate code path per mode.

| Mode | Exploitation ceiling | Post-exploitation | Report framing |
|---|---|---|---|
| `pentest` | `exploited` (safe proof) | Not authorized | Penetration Test, findings-centric |
| `bugbounty` | `post_exploited` (bounded) | Bounded, canary-only | Bug Bounty, impact-first, strongest chain surfaced |
| `redteam` | `cleaned_up` (full kill chain) | Authorized, with cleanup | Red Team, attack narrative, kill-chain timeline, MITRE ATT&CK matrix, post-exploitation evidence |

### Functional Role Pipeline

Technology expertise is swappable; the functional roles are constant. Planning,
execution, and verification are separated so no agent grades its own work, every finding
must survive an independent, evidence-gated review before it reaches the report. On a
genuinely borderline call, any agent can request a multi-model second opinion from the
tool-free `oracle`.

```mermaid
flowchart LR
  PL["Planner<br/>attack tree · coverage"] --> OR["Orchestrator<br/>route · RoE ceiling"]
  OR --> SP["Specialist agents<br/>engineer · execute via MCP"]
  SP -. hard call .-> OC["Oracle<br/>Mixture-of-Agents consult"]
  OC -. verdict .-> SP
  SP --> VE["Verifier<br/>independent · evidence-gated"]
  VE -->|uphold| RP["Report + coverage oracle"]
  VE -->|downgrade / reject| OR
  RP --> CU["Curator<br/>distill lessons"]
  CU --> SK["Skill synthesis<br/>merge / create learned-*"]
  SK -. focus recall .-> PL
  RP -. model outcomes .-> RT["Adaptive routing"]
  RT -. best model .-> OR
```

### Adaptive Intelligence and Resilience

Beyond the per-run pipeline, Batitong compounds expertise and stays productive on
unreliable free models through four cooperating subsystems.

- **Mixture-of-Agents (MoA) consult.** For a borderline true-positive or exploitability
  decision, `consult()` asks the same question to two or three independent free models in
  parallel (the proposers), then a single aggregator reconciles their answers into one
  calibrated verdict with an agreement score and confidence label. The proposers and
  aggregator run on the tool-free `oracle` agent, so the panel can only reason, it can
  never execute tools, spawn agents, or touch the campaign lifecycle.
- **Adaptive model routing.** Every campaign credits the model that produced its results
  against the target's technology planes. Future launches route to the historically
  strongest available free model per plane; the ranking is exposed in the console's
  **Model Routing** panel.
- **Model resilience and fallback.** A watchdog continuously inspects each launch and
  fails over to the next model when the current one dies on exit, produces essentially no
  output, stalls before any real work, or hangs mid-engagement (its log stops growing).
  A fallback retires the superseded campaign and its worker before respawning, preserving
  the invariant of exactly one live campaign per launch.
- **Self-improving knowledge cycle.** The loop closes end to end: verified findings are
  mined into evidence-gated lessons, each validated against a canonical vulnerability
  category; recurring lessons are synthesized into live skill knowledge, merged into the
  matching curated skill or promoted into a new `learned-*` skill; and a
  technology-focused launch recalls the fresh lessons and matured skills for its scope and
  vulnerability classes before applying generic methodology. Lessons that stop recurring
  rotate out, so the knowledge base tracks the current environment rather than growing
  without bound.

### Architecture Overview

<div align="center">

<img src="docs/pics/Batitong-Arch.png" alt="Batitong end-to-end architecture" width="900" />

</div>

The user drives Batitong from the CLI or Web UI; the orchestrator (opencode / LLM)
reasons and plans while the MCP server mediates every action against the isolated
Kali-Tools container. `MODE` selects one of three orchestrators, which then run the same
shared pipeline, init and recall memory, recon, plan, dispatch specialists, execute via
MCP, verify, gate on coverage, and report, feeding lessons and matured skills back into
the next run.

```
User ──> Batitong CLI / Web UI
   │
   ▼
OpenCode  ──  planner · orchestrator (mode) · specialists · verifier · curator
   │
   ▼
MCP server (execution control)  ──>  Docker Toolbox (50+ tools)
   │
   ▼
Dashboard store  ──  campaigns · findings · infrastructure · artifacts · lessons · skills · model-routing
   │
   ▼
web-api  ──>  web-ui (Mission Control · mode-adaptive reports)
```

```mermaid
sequenceDiagram
  participant U as User
  participant O as Orchestrator
  participant P as Planner
  participant A as Specialist Agent
  participant M as MCP · Toolbox
  participant V as Verifier
  participant D as Dashboard / Lessons

  U->>O: TARGET + MODE + FOCUS flags
  O->>D: init campaign (+ prior-run memory)
  O->>P: plan (attack tree · coverage)
  O->>A: dispatch specialist agent(s)
  A->>M: execute real tool (nmap / sqlmap / netexec …)
  M-->>A: raw output
  A->>D: push finding (evidence) + infra node
  D->>D: server gate (CVSS · severity · dedup)
  O->>V: independent verification
  V-->>D: uphold / downgrade / reject
  O->>D: coverage oracle → finalize → report
  D->>D: curator distills lessons (for next run)
  D-->>U: live findings + mode-adaptive report
```

The model reasons and plans. The MCP server mediates every action. The toolbox executes
tools in isolation inside Docker. Skills are markdown files that agents read on demand
to apply advanced technique knowledge without polluting their base context.

> For the complete architecture breakdown (deployment diagrams, network flows, and
> security boundaries), see the [Full Documentation, Architecture](docs/full.md#iv-architecture).

### Docker Service Map

| Service | Container Name | Purpose |
|---|---|---|
| `opencode` | `opencode` | LLM reasoning engine + MCP server + all agents |
| `batitong` | `batitong` | Offensive-security toolbox (Kali-based) — isolated execution sandbox for every tool invocation |
| `web-api` | `batitong-web-api` | FastAPI backend, campaign storage, findings, reports, proxy chain |
| `web-ui` | `batitong-web-ui` | nginx serving React SPA, Mission Control console |
| `ollama` *(optional)* | `batitong-ollama` | Local zero-cost LLM runtime (`--profile local-llm`), bypasses the hosted free-tier quota entirely |

`opencode` and `batitong` use Docker **host networking** (so CDP/ADB/local-MCP integrations on
loopback are directly reachable without extra `ports:` plumbing); `web-api` and `web-ui` sit on
an isolated bridge network (`batitong-web`) and are the only components exposed to the operator's
browser. The `opencode` container mounts agent and skill files from `batitong-settings/` as live
bind-mounts, no rebuild needed when editing agents or skills.

---

## Agents (64)

Batitong ships with 64 configured agents (3 engagement-mode orchestrators, 5 PGRS functional roles, and 56 domain-specific technology and post-exploitation specialists). One of three engagement orchestrators runs per
assessment — selected by the `MODE` parameter — fingerprints the target, and dispatches the
appropriate specialist agents. Multiple agents can execute in parallel across hybrid
architectures.

### Engagement Orchestrators

`MODE` selects exactly one orchestrator per run. The three share a common skeleton but
remain separate agents by design, so one mode's Rules of Engagement never govern another
(a pentest run's low-noise constraints must not throttle a red-team run).

| Agent | ID | Engagement | Rules of Engagement |
|---|---|---|---|
| **Pentest Orchestrator** | `pentest` | `MODE=pentest` (default) | Confirm and safely prove; stop before post-exploitation. Findings cap at `exploited`. |
| **Red Team Orchestrator** | `redteam` | `MODE=redteam` | Authorized full kill chain — initial access, privilege escalation, lateral movement, bounded canary exfiltration, takeover, cleanup. |
| **Bug Bounty Orchestrator** | `bugbounty` | `MODE=bugbounty` | Narrow-but-deep, FOCUS-driven; chain to maximum impact with one bounded, out-of-band-confirmed proof step. |

Each orchestrator fingerprints the target, dispatches specialist sub-agents, chains
findings, and produces the final mode-adaptive report (see [Engagement Modes](#engagement-modes)).

### Functional Role Agents

Alongside the technology specialists, five constant PGRS role agents enforce a
plan → test → verify → learn discipline that is independent of the executor:

| Agent | ID | Role |
|---|---|---|
| **Planner** | `planner` | Read-only. Builds the attack tree and coverage stop-condition after recon. Never exploits or finalizes. |
| **Tester** | `tester` | Independent exploit-reproduction agent (STEP C.4). Re-executes claimed PoCs to upgrade confirmed findings to `exploited`, record footholds, or stamp `not_exploitable`. |
| **Verifier** | `verifier` | Independent, evidence-gated critic. Upholds, downgrades, or rejects each confirmed/exploited finding before it enters the report. |
| **Curator** | `curator` | Read-only. At engagement close, distills verified outcomes into generalizable, evidence-backed lessons for future runs. |
| **Oracle** | `oracle` | Tool-free reasoning agent. Powers the Mixture-of-Agents consult, a panel of independent models that adjudicates borderline true-positive and exploitability calls. Has no tools and cannot touch the campaign lifecycle. |

### Web Application Agents

| Agent | ID | Triggered When |
|---|---|---|
| **Node.js / Express / Angular** | `nodejs` | Express headers, `/api/` REST endpoints, Angular/React/Vue SPA, JWT patterns, Socket.IO, Webpack bundles |
| **NestJS / Next.js** | `nest` | `/_next/` paths, `__NEXT_DATA__`, NestJS Swagger at `/api/docs`, `@nestjs` in errors |
| **PHP** | `php` | `X-Powered-By: PHP`, `.php` extensions, `PHPSESSID`, PHP error traces |
| **Flask / Django** | `flask` | Werkzeug/gunicorn server, Jinja2 errors, Django admin, Flask session cookies |
| **Spring Boot** | `springboot` | `/actuator/` endpoints, Whitelabel error page, `/swagger-ui.html`, JSESSIONID |
| **ASP.NET** | `aspnet` | `X-Powered-By: ASP.NET`, `__VIEWSTATE`, `.aspx/.asmx/.svc`, IIS server, Blazor/SignalR |
| **Ruby on Rails** | `ruby` | `X-Runtime` header, `.rb` in errors, Rails cookie format, `/rails/info/` |
| **GraphQL** | `graphql` | `/graphql` path, introspection response, `__schema`, Apollo/Hasura/graphql-ws indicators |
| **Headless Browser** | `headless-browser` | Heavy JavaScript SPA, WebSocket-only auth flows, Lightpanda/Puppeteer required |

### CMS / LMS Agents

| Agent | ID | Triggered When |
|---|---|---|
| **WordPress** | `wordpress` | `wp-login`, `wp-admin`, `wp-content`, `wp-json`, `xmlrpc.php` |
| **Drupal** | `drupal` | `drupal.js`, `jsonapi`, `X-Drupal-Cache`, `sites/default` |
| **Joomla** | `joomla` | `/administrator`, `com_` components, `joomla.xml` |
| **Magento** | `magento` | `X-Magento-Vary`, `/rest/V1/`, `/graphql`, `/pub/static/` |
| **PrestaShop** | `prestashop` | `PrestaShop-*` cookie, `/api/`, `/webservice/` |
| **Moodle** | `moodle` | `login/index.php`, `MoodleSession`, `webservice/rest` |

### Infrastructure / Post-Exploitation Agents

| Agent | ID | Description |
|---|---|---|
| **Active Directory** | `ad` | Kerberoasting, AS-REP roasting, BloodHound path analysis, DCSync, ADCS ESC1/8, GPO/ACL abuse, Shadow Credentials, pass-the-hash/ticket |
| **Kubernetes** | `kubernetes` | API server anon access, kubelet exec (10250), etcd 2379, RBAC misconfig, SA token abuse, container escape |
| **Infrastructure / Network** | `infrastructure` | Port discovery, deep per-service enumeration, version-to-CVE mapping, credential attack, network exploitation |
| **Bypass / Evasion** | `bypass` | WAF/CDN bypass, 401/403 access-control bypass, auth gate bypass, rate-limit evasion, MFA/2FA bypass, SSRF allowlist bypass, CSP/CSRF bypass |
| **Takeover Chains** | `takeover` | RCE→shell→admin, account takeover (ATO), subdomain takeover, domain takeover, host/network privesc→lateral→DA, cloud IMDS/IAM takeover |
| **Credential Access** | `credential-access` | LSASS/SAM/NTDS dumps, Kerberoasting, DPAPI secrets, Linux shadow/keyring, web-app config harvest, browser vault, cloud/K8s secrets, LLMNR relay |
| **Lateral Movement** | `lateral-movement` | BloodHound path traversal, Pass-the-Hash/Ticket, WMI/PSExec/WinRM, SSH pivoting, SOCKS tunnel (chisel/ligolo-ng), RDP hijack, DCOM |
| **Exfiltration / C2** | `exfiltration` | Sensitive file discovery, staging (compress/encrypt), DNS tunneling, HTTPS C2, LOLBins exfil, cloud storage drop, anti-detection timing |

### Mobile Offensive Security Agent

| Agent | ID | Description |
|---|---|---|
| **Mobile Offensive Security** | `mobile` | Autonomous Android and iOS assessment via the native mobile toolbox (adb, Frida, jadx, apktool, Objection, mitmproxy) running inside the container. Static and dynamic analysis of APK/AAB/IPA artifacts and live ADB-connected devices: decompilation, secret/endpoint/JWT/Firebase extraction, certificate-pin and exported-component enumeration, deep-link and intent-injection probing, runtime instrumentation, and traffic interception. Dispatched when `SURFACE=mobile`, `FOCUS=mobile`, or the target is a package name, app artifact, or ADB device serial. |

### Agent Dispatch Priority

```
pentest (always running)
│
├── Initial fingerprint:
│     CMS?       → dispatch CMS agent
│     Node.js?   → dispatch nodejs
│     GraphQL?   → dispatch graphql
│     REST API?  → load api-testing skill + nodejs/framework agent
│     Spring?    → dispatch springboot
│     ASP.NET?   → dispatch aspnet
│     Mobile app?→ dispatch mobile (.apk/.aab/.ipa, package, ADB serial)
│     ...
│
├── After foothold established:
│     Hash obtained?       → dispatch credential-access
│     Creds available?     → dispatch lateral-movement
│     On AD network?       → dispatch ad
│     K8s cluster?         → dispatch kubernetes
│     Sensitive data found?→ dispatch exfiltration
│
└── Cross-cutting (can be dispatched at any phase):
      Bypass needed?   → dispatch bypass
      Takeover chain?  → dispatch takeover
```

> For the full agent structure, lifecycle, and instructions for building custom agents,
> see the [Full Documentation, AI Agents](docs/full.md#v-ai-agents).

---

## Attack Skills

Skills are specialized markdown knowledge files that agents read on demand to apply
advanced techniques without inflating their base context. They live in
`batitong-settings/skills/` and are mounted read-only into the container. The library
holds 100+ skill packs: the primary technique packs listed below, a per-vulnerability
`hunt-*` playbook set, and the `learned-*` skills the platform synthesizes from its own
verified findings (see [Adaptive Intelligence and Resilience](#adaptive-intelligence-and-resilience)).

### Web / API Skills

| Skill | Loaded By | Coverage |
|---|---|---|
| **api-testing** | pentest, nodejs | API docs discovery (Swagger/OpenAPI), HTTP verb abuse (OPTIONS→PATCH/DELETE), server-side parameter pollution (SSPP query string + REST URL), mass assignment, shadow endpoint enumeration |
| **graphql-pentest** | pentest, graphql, nodejs | Endpoint discovery, introspection WAF bypass (CRLF, Unicode, Tab encoding), hidden field IDOR, getUser ID enumeration, alias brute force (rate-limit bypass), CSRF via `x-www-form-urlencoded` |
| **web-access-control** | pentest, nodejs | IDOR (horizontal/vertical), Insecure Direct Object Reference, BOLA, API version bypass, access control matrix |
| **web-injection** | pentest, nodejs, graphql | SQLi, NoSQLi, command injection, XXE, SSTI (Jinja2/Twig/EJS/Freemarker), template engine RCE chains |
| **web-ssrf** | pentest, nodejs | SSRF (blind/OOB, Collaborator), SSRF via URL/file parameters, cloud metadata (AWS/GCP/Azure IMDS), gopher protocol, DNS rebinding |
| **web-xss** | pentest, nodejs | DOM XSS, reflected, stored, AngularJS/Angular sandbox escape, CSP bypass, postMessage hijacking |
| **auth-session** | pentest, nodejs, graphql | JWT attacks (alg:none, HS256/RS256 confusion, weak secret crack), OAuth 2.0 flows, session fixation, cookie attribute audit, MFA bypass |
| **bypass-evasion** | pentest, bypass | WAF bypass (encoding, case variation, comment injection), 401/403 bypass techniques, rate-limit bypass, header injection |
| **takeover** | pentest, takeover | Subdomain takeover (Cloudflare, Azure, Vercel, S3 CNAME), account takeover chains, OAuth redirect_uri takeover |

### Infrastructure / Post-Exploitation Skills

| Skill | Loaded By | Coverage |
|---|---|---|
| **active-directory** | ad | Kerberoasting/AS-REP, BloodHound, DCSync, Shadow Credentials, ADCS ESC1/4/8, GPO abuse, ACL abuse, DNSAdmins→SYSTEM, Exchange WriteDACL, LLMNR/NBT-NS poisoning |
| **opsec-stealth** | ad, exfiltration | EDR evasion (AMSI bypass, AppLocker, LOLBins), direct syscalls (SysWhispers3/HellsGate), WMI event log cleanup, Cloudflare domain fronting, process impersonation, polymorphic payloads, BYOVD |
| **post-exploitation** | ad, lateral-movement | LOLBins lateral movement (certutil/bitsadmin/regsvr32/mshta), DCOM lateral movement, WMI event persistence + cleanup, automated host discovery, credential re-use spray |
| **privilege-escalation** | pentest, infrastructure | Linux privesc (SUID/sudo/cron/capabilities/kernel), Windows privesc (SeImpersonate, AlwaysInstallElevated, unquoted service paths, scheduled tasks) |
| **network-services** | infrastructure | Service-specific enumeration (SMB, LDAP, RDP, SMTP, FTP, SNMP, MSSQL), credential attacks, version-to-CVE mapping |
| **cloud-k8s** | kubernetes, infrastructure | AWS S3/IAM/IMDS, GCP service accounts, Azure Managed Identity, K8s RBAC, SA token abuse, container escap 
Node/edge adalah proses, file, dan syscall. Paper ini tidak mengevaluasi sesi interaksi agent–application.e, Helm/Tiller remnants |
| **ai-llm-target** | pentest | Prompt injection, indirect injection, ASCII smuggling (Unicode Tags U+E0000), tool-use exfiltration, system prompt extraction, cross-tenant IDOR via AI features |

### Mobile Offensive Security Skills

| Skill | Loaded By | Coverage |
|---|---|---|
| **android-offsec** | mobile | Lock-screen and device access, forensic extraction, APK reverse engineering, deep-link and IPC abuse, traffic interception, app-data and wallet theft, CVE research, chain-of-custody evidence capture |
| **apk-redteam-pipeline** | mobile | End-to-end APK pipeline: acquisition, jadx decompilation, secret/URL/JWT/Firebase grep, certificate-pin extraction, exported-component enumeration, Frida runtime instrumentation, intent-injection probes |

### Quality Assurance Skill

| Skill | Loaded By | Coverage |
|---|---|---|
| **finding-qualification** | All agents (mandatory before `push_finding`) | RAW ARTIFACT GATE (empty raw_request → UNCONFIRMED), JWT-specific rules (alg:none = CONFIRMED; secret not cracked = UNCONFIRMED), REMEDIATION MANDATE (every finding must have non-empty remediation), CVSS floor enforcement |

---

## Web Console

In addition to the command-line interface, Batitong includes a web console
("Mission Control") served by the `web-ui` service and reachable at
`http://localhost:8080` once the stack is running.

The console is a read-only monitoring and reporting interface. It communicates with the
`web-api` service, which exposes campaign data over a read-only HTTP API (the only
state-changing endpoint is the campaign launch action). The console provides:

- Live campaign monitoring, including streamed command output.
- A findings view with a severity breakdown, analytics charts (severity radial/polar,
  category radar, and open-vs-exploited exploitation posture), and per-finding evidence.
- A per-campaign **Evidence** tab listing collected artifacts (screenshots and redacted
  extraction proof), each cross-linked to its source finding.
- Report viewing, including a professional, printable, **mode-adaptive** report layout
  (kill-chain timeline and MITRE ATT&CK matrix for red-team engagements; impact-first
  ordering for bug-bounty).
- A **Knowledge Graph** of the self-improving cycle and a **Model Routing** panel that
  ranks free models per technology plane by their historical outcomes.
- A **Mobile** console for ADB-connected devices: live screen mirroring with tap input,
  package enumeration, logcat streaming, and APK/AAB/IPA upload with static analysis.
  During a live engagement the same mirror is embedded as a **Device Mirror** tab inside
  the campaign view when a device is connected.
- A Settings page with a read-only capability catalog listing the connected MCP servers
  and tools, the configured agents, and the available workflow skills.

### Console Walkthrough

**Mission Control**, the dashboard summarizes active campaigns, severity distribution,
and recent activity at a glance.

![Mission Control dashboard](docs/pics/dashboard.png)

**Campaigns**, browse every assessment and drill into a single campaign for its live
timeline, target details, and discovered assets.

![Campaigns list](docs/pics/campaigns.png)

![Campaign detail](docs/pics/campaign-detail.png)

**Findings**, review vulnerabilities with severity tags and per-finding evidence.

![Findings view](docs/pics/findings.png)

**Reports**, read the generated penetration test report in a professional, printable
layout.

![Report view](docs/pics/report.png)

**Prompts**, interactive prompt window for analysis container.

![Prompt view](docs/pics/prompt.png)

**Launch**, start a new assessment by defining a target and scope.

![Launch view](docs/pics/launch.png)

**Settings**, inspect the read-only capability catalog: connected MCP servers and
tools, configured agents, and available workflow skills.

![Settings capability catalog](docs/pics/settings-capabilities.png)

---

## Scope Definition

Scope is defined directly on the command line.

**Quick assessment (no additional configuration):**

```bash
./batitong.sh "TARGET: http://172.19.0.3:3000"
```

**Bug bounty mode (flags are interpreted automatically):**

```bash
./batitong.sh "TARGET: https://app.example.com PROGRAM=\"Example BB\" FOCUS=sqli,xss,idor NOISE=moderate FORMAT=h1"
```

**Engagement mode (`MODE`):**

```bash
./batitong.sh "TARGET: https://corp.example.com MODE=redteam FOCUS=active-directory"
```

`MODE=pentest` (default, safe proof) · `MODE=bugbounty` (bounded post-exploitation,
impact-first report) · `MODE=redteam` (full kill chain, MITRE ATT&CK report). See
[Engagement Modes](#engagement-modes).

**Single-host lock (`SCOPE=host`):**

```bash
./batitong.sh "TARGET: https://app.example.com SCOPE=host FOCUS=idor,ssrf"
```

`SCOPE=host` collapses the engagement to the exact target host: the orchestrator skips
subdomain enumeration and deep-maps only that host (depth over breadth), logging sibling
assets instead of probing them. Omit it (or `SCOPE=full`) for the default full
attack-surface enumeration.

**Mobile assessment (`SURFACE=mobile`, a package name, or an app artifact):**

```bash
./batitong.sh "TARGET: com.example.app SURFACE=mobile FOCUS=android-apk"
```

### Available FOCUS Flags

**Technology focus**, biases the orchestrator toward a specific stack:

| Flag | Dispatches / Loads |
|---|---|
| `wordpress`, `drupal`, `joomla`, `magento`, `prestashop`, `moodle` | CMS-specific agent |
| `php`, `flask`, `ruby`, `spring-boot`, `aspnet` | Framework-specific agent |
| `nodejs`, `nestjs`, `angular` | Node.js/Express/Angular agent |
| `graphql` | GraphQL agent + graphql-pentest skill |
| `api` | REST API surface → api-testing skill |
| `kubernetes` | Kubernetes agent |
| `active-directory` | Active Directory agent |
| `infrastructure` | Network / host enumeration agent |
| `bypass` | WAF/auth bypass agent |
| `takeover` | Takeover chains agent |
| `credential-access` | Credential dumping agent |
| `lateral-movement` | Lateral movement agent |
| `exfiltration` | Exfiltration / C2 agent |
| `ai-llm` | AI/LLM target → ai-llm-target skill |
| `mobile`, `android-apk`, `ios` | Mobile agent + android-offsec / apk-redteam-pipeline skills (also selectable with `SURFACE=mobile`) |
| `client-side` | Client-side / DOM-focused testing |

**Attack focus**, raises priority for specific vulnerability classes:

```
sqli, xss, rce, ssrf, idor, auth-bypass, csrf, xxe, ssti, lfi,
deserialization, jwt, nosqli, cors, open-redirect, brute-force,
race-condition, prompt-injection, mass-assignment, sspp, api-docs
```

Supported flags include `MODE`, `FOCUS`, `SCOPE`, `EXCLUDE`, `CREDS`, `TOKEN`, `NOISE`,
`SEVERITY`, `FORMAT`, `TARGETS`, `OUT`, `PROGRAM`, `SAFE_HARBOR`, and others, all
interpreted by the model.

> For the complete flag reference, asset types, free-form `EXCLUDE`/`FOCUS` syntax, and
> advanced multi-target scoping, see the
> [Full Documentation, Scope Definition](docs/full.md#ii7c-launch-batitong-with-tui-console).

---

## Integrated Toolbox

Batitong ships with a purpose-built Docker image containing 50+ security tools, compiled
and optimized in a multi-stage build:

| Category | Tools (examples) |
|---|---|
| Port scanning | Naabu, Masscan |
| Web scanning | Nuclei, ffuf, dirb, sqlmap, Arjun, wafw00f |
| Reconnaissance and crawling | Subfinder, Katana, Waybackurls, httpx |
| CMS | WPScan, CMSeeK, WhatWeb |
| Active Directory | NetExec, BloodHound, Impacket (30+ scripts) |
| Kubernetes | kubectl, Kubescape, Kubeletctl |
| Network | Hydra, curl, dig, SNMP tools |
| Browser | Lightpanda (headless) |
| Mobile | adb, Frida, jadx, apktool, Objection, mitmproxy |

All tools are available on the container path; no per-tool path configuration is
required.

> For the complete tool list with installation details and instructions for adding new
> tools, see the [Full Documentation, Toolbox](docs/full.md#vi-toolbox).

---

## Documentation Guide

The [Full Documentation](docs/full.md) covers operation of the platform in detail. The
table below references the most important sections:

| Topic | Description | Link |
|---|---|---|
| GPU and Driver Setup | NVIDIA troubleshooting for Docker, WSL, and native Linux | [GPU Guide](docs/full.md#ii2-batitong--gpu-troubleshooting-guide-official) |
| Environment Variables | OpenCode `v1.18.35` default, `local-llm` / Ollama, Launch-Form API keys | [Environment Config](docs/full.md#ii3-configuration-of-environment-variables) |
| Startup and Build | `install.sh` behavior, Docker Compose build, stack management | [Build and Launch](docs/full.md#ii6-build-and-launch-batitong) |
| Scope and Flags | `TARGET` syntax, FOCUS/EXCLUDE/CREDS/TOKEN/NOISE/FORMAT | [Scope Definition](docs/full.md#ii7c-launch-batitong-with-tui-console) |
| Assessment Workflow | Discovery, fingerprinting, agent dispatch, and reporting, step by step | [Assessment Engine](docs/full.md#ii7d-how-to-use-the-batitong-assessment-engine) |
| Real-Time Session Logs | Monitor commands executed by the MCP server | [Session Logs](docs/full.md#ii7e-step-1--start-an-assessment) |
| AI Agents (64) | Mode orchestrators, PGRS functional roles, and technology specialists | [AI Agents](docs/full.md#v-ai-agents) |
| Attack Skills | Primary technique packs, the `hunt-*` playbook set, and auto-synthesized `learned-*` skills | [Attack Skills](docs/full.md#v-ai-agents) |
| Architecture | Deployment diagrams, Docker service map, security boundaries, execution flow | [Architecture](docs/full.md#iv-architecture) |
| Toolbox | Complete tool list, adding tools, Docker image internals | [Toolbox](docs/full.md#vi-toolbox) |
| MCP Workflows | Workflow structure, custom workflows, best practices | [MCP Workflows](docs/full.md#vii-mcp-workflows) |
| Available Tools List | Full table of 50+ tools with paths and sources | [Tools List](docs/full.md#vi10-toolbox-list) |
| Training Labs | Recommended vulnerable labs for evaluating Batitong | [Pentester Labs](docs/full.md#vi11-bonus-pentester-lab-to-train-batitong) |

---

## Use Cases

Batitong is intended for a range of security-testing scenarios:

- **Security teams** running continuous automated testing across infrastructure.
- **DevSecOps pipelines** integrating automated assessments into CI/CD workflows.
- **Bug bounty researchers** accelerating target analysis.
- **Security researchers** exploring attack surfaces with an adaptive testing platform.
- **Training and education** providing guided, reproducible assessments.

---

## Example Prompts

```bash
# Web application, quick mode
./batitong.sh "TARGET: http://172.19.0.3:3000"

# REST API testing
./batitong.sh "TARGET: https://api.example.com FOCUS=api,idor,mass-assignment"

# GraphQL endpoint
./batitong.sh "TARGET: https://app.example.com/graphql FOCUS=graphql,idor,csrf"

# Bug bounty engagement with multiple focus areas
./batitong.sh "TARGET: https://app.example.com PROGRAM=\"Example BB\" FOCUS=sqli,rce,ssrf,idor EXCLUDE=H1 FORMAT=h1 NOISE=low"

# Red team engagement, full kill chain, MITRE ATT&CK report
./batitong.sh "TARGET: https://corp.example.com MODE=redteam FOCUS=active-directory,lateral-movement,exfiltration"

# Bug bounty mode, bounded post-exploitation, impact-first report
./batitong.sh "TARGET: https://app.example.com MODE=bugbounty FOCUS=idor,ssrf,rce"

# Active Directory assessment
./batitong.sh "TARGET: 192.168.1.10 FOCUS=active-directory CREDS=domain\\user:password"

# Multi-target with credentials and scope
./batitong.sh "TARGET: https://app.acme.com PROGRAM=\"Acme 2026\" TARGETS=*.acme.com,API:https://api.acme.com/v2 OUT=payments.acme.com FOCUS=sqli,rce,ssrf CREDS=user:test@acme.com:P@ss FORMAT=h1 NOISE=stealth SAFE_HARBOR=yes"

# AI / LLM target
./batitong.sh "TARGET: https://chatapp.example.com FOCUS=ai-llm,prompt-injection"

# Mobile application — Android APK static and dynamic analysis
./batitong.sh "TARGET: com.example.app SURFACE=mobile FOCUS=android-apk"

# Stealth / evasion mode
./batitong.sh "TARGET: https://target.example.com FOCUS=bypass NOISE=stealth"
```

> For additional examples, including DVGA, Juice Shop, and headless-browser scenarios,
> see the [Full Documentation, Prompt Examples](docs/full.md#iii-uses).

---

## Responsible Use

Batitong executes real offensive-security tooling against the targets you specify. Only
use it against systems you own or are explicitly authorized to test. Unauthorized testing
may be illegal and is solely the user's responsibility.

**Known limitation — scope enforcement is advisory, not a code-level guarantee.** The
Rules-of-Engagement (RoE) boundaries described in each agent's `.md` prompt
(`conf/agents/*.md`) — in-scope hosts, out-of-scope exclusions, exploitation ceiling — are
*instructions the LLM is expected to follow*, not a hard constraint enforced by the MCP
tool executor (`mcp/src/tools/core/executor.py`). The executor's code-level safety rails
are: (1) a tool-name allow-list, (2) a destructive-pattern blocklist (`rm -rf /`, `dd if=`,
`mkfs`, fork bombs, etc.), and (3) full command execution confined to the isolated
`batitong` toolbox container — it does **not** parse a command's embedded hostnames/IPs
against the active campaign's declared scope. A prompt-injected or misbehaving model could
therefore issue an out-of-scope command that still passes these checks. Operators must
actively supervise live campaigns (the dashboard streams every command in real time) and
must only point Batitong at infrastructure they are authorized to test.

---

## Citation

If you use Batitong or the Proof-Gated Reliability Scaffold (PGRS) pattern in academic or engineering work, please cite:

```bibtex
@article{wahid2026pgrs,
  author  = {Wahid, Abd. Rahman},
  title   = {An Architectural Pattern for Efficient Offensive Security on Stochastic Substrates},
  journal = {Journal of Cyber Security},
  year    = {2026},
  note    = {Article TSP\_JCS\_92226},
  doi     = {10.32604/jcs.2026.092226},
  url     = {https://doi.org/10.32604/jcs.2026.092226}
}
```

---

## Contributing

Batitong is open source and welcomes contributions, whether adding specialist agents (`conf/agents/`), integrating tools (`Dockerfile` / `setup*.sh`), creating workflows ([`mcp/WORKFLOW_GUIDE.md`](mcp/WORKFLOW_GUIDE.md)), or improving documentation ([`docs/full.md`](docs/full.md)).
See [CONTRIBUTING.md](CONTRIBUTING.md) for the full guide (local dev setup, validators to run
before opening a PR, commit conventions), [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md), and
[CHANGELOG.md](CHANGELOG.md) for release history. Found a vulnerability in Batitong's own code?
Please follow [SECURITY.md](SECURITY.md)'s private disclosure process instead of a public issue.

---

## License

This project is licensed under the GNU General Public License v3.0. See [LICENSE](LICENSE)
for details.

---

<div align="center">

**Computer and Security Research · COCONUT Computer Club**

Open Source · PGRS Verified · OpenCode `v1.18.35`

[Star us on GitHub](https://github.com/mamanwhide/Batitong) · [Full Documentation](docs/full.md)

</div>
