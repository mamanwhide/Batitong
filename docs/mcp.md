# Batitong — MCP Boundary (Total Mediation in PGRS)

This document describes the **Batitong MCP server** (`mcp/src/server.py`): its role as the **Total-Mediation Boundary ($\mu$)** of the **Proof-Gated Reliability Scaffold (PGRS)** (*Journal of Cyber Security*, Article `TSP_JCS_92226`), how it enforces the deterministic invariants $E_1$–$E_6$, and how to extend it safely.

Intended audience:
- security architects & researchers
- backend developers
- AI / agentic-reliability engineers
- offensive-security practitioners

---

## 1. What is the MCP in Batitong?

The MCP (Model Context Protocol) is the **total-mediation security and execution boundary ($\mu$)** between:

- the stochastic LLM executor (**OpenCode `v1.18.35`** and its Markdown agents, with direct `bash`/`edit`/`write`/`webfetch` denied),
- the deterministic PGRS control layer (`live_push.py`, `moa.py`, `json_storage.py`) and the isolated Docker offensive toolbox (`batitong`).

The LLM executor **never touches tools, containers, or campaign records directly**. Every diagnostic check, state write, adjudication consult, and offensive execution passes through an audited `@mcp.tool()` gateway.

---

## 2. Role of the Batitong MCP

The MCP is responsible for:

- exposing **controlled functions** to the AI,
- executing commands inside the Docker toolbox,
- providing ready-to-use **operational workflows**,
- preventing any unauthorized action.

---

## 3. Technical implementation

The Batitong MCP is implemented with **FastMCP**.

Location:

```
mcp/src/server.py
```

It exposes:
- simple tools,
- advanced tools,
- dynamic workflows.

---

## 4. Exposed MCP tools

### 4.1 Health and diagnostics

- `health_check`
- `check_tool`
- `diagnose`

These let the AI verify the state of the system **before testing**.

---

### 4.2 Generic execution

- `execute_command`
- `list_allowed_tools`

Characteristics:
- strict allowlist,
- protection against dangerous commands,
- controlled timeouts.

---

### 4.3 Dynamic workflows

- `list_workflows`
- `run_workflow`

Workflows are discovered **automatically** at runtime.

---

### 4.4 Dashboard, evidence, and lifecycle

The MCP also mediates the live assessment record. These tools write the campaign,
findings, infrastructure graph, and evidence that the console and reports render:

- `dashboard_init_campaign` — open a campaign and seed cross-run memory.
- `dashboard_push_finding` — push an evidence-backed finding through the server-side
  Exploitation-Verification Gate (the server may downgrade a claimed status when evidence
  is missing). The response also carries a **re-attempt directive** when a closeable evidence
  gap caused a downgrade, and any **composition opportunities** the new finding unlocks.
- `dashboard_push_infra_node` — add a node to the infrastructure graph.
- `dashboard_save_artifact` — store a screenshot or redacted extraction proof.
- `dashboard_get_target_intel` — read accumulated intelligence for the target.
- `dashboard_finalize_campaign` — run the coverage gate and generate the report.

---

### 4.5 Self-improvement and multi-model reasoning

These tools drive the platform's adaptive layer. They are deterministic and evidence
gated — there is no LLM in the write path:

- `dashboard_record_lesson` — record an additive, evidence-backed lesson, tagged with a
  validated vulnerability category. Rejected unless it traces to a confirmed finding.
- `dashboard_get_lessons` — recall lessons for a technology or vulnerability scope.
- `dashboard_synthesize_skills` — turn validated lessons into live skill knowledge, merged
  into a matching technique skill or promoted into a new `learned-*` skill.
- `dashboard_get_focus_knowledge` — for a launch focus, return the still-fresh lessons and
  matured skills for its scope and vulnerability classes (the recall step of the cycle).
- `dashboard_consult` — the Mixture-of-Agents consult: a panel of independent free models
  adjudicates a borderline true-positive or exploitability call on the tool-free `oracle`
  agent. It reasons only; it cannot execute tools or alter the lifecycle.

---

### 4.6 Attack composition, orchestration, and diagnostics

These tools turn isolated findings into end-to-end kill chains and expose the platform's
adaptive health. They are deterministic and read-only unless noted:

- `dashboard_record_access` / `dashboard_get_access` — record and recall obtained footholds
  (credential, token, session, shell, host) so later specialists chain from them.
- `dashboard_next_moves` — the live "what to do next" surface: composition opportunities
  (findings/footholds that combine into a larger chain), open exploitation gaps, and ranked,
  budget-bounded **dispatch directives** (re-dispatch a specialist, close out a spent lead,
  pivot from a foothold, or fuse findings into one chain).
- `dashboard_replan` — a bounded reactive re-plan: a live attack-graph briefing (planes,
  findings, footholds, gaps, directives) to plan the next kill-chain segment when a material
  change appears.
- `dashboard_attack_graph` — the explicit typed attack-graph DAG (asset → finding → foothold
  → objective) with a summary of paths to the objective and dead-end findings.
- `dashboard_feedback_debt` — a read-only diagnostic that quantifies feedback-loop /
  entrenchment debt in the adaptive routing and lesson-mining loops, with recommendations to
  restore exploration.
- `dashboard_synthesize_credentials` — **authorized engagements only, off by default,
  in-scope only:** synthesize a bounded targeted wordlist from harvested patterns and return
  a scope-gated spray *plan* (never auto-executed) for the RCE → harvest → lateral pivot.

---

## 5. Interaction with Docker

The MCP relies on:
- the local Docker API,
- a dedicated client (`BatitongDockerClient`),
- a fixed container name (`batitong`).

As a result, the MCP:
- does not depend on the user shell,
- does not depend on the host,
- remains isolated.

---

## 6. Example usage from the AI side

In the OpenCode chat:

> "run a vulnerability scan on example.com"

The AI:
1. identifies the need,
2. selects the workflow,
3. calls `run_workflow`,
4. interprets the results,
5. chains further actions if required.

---

## 7. Security by design

The MCP enforces:
- no free-form execution,
- no direct Docker access,
- no uncontrolled mounts,
- no implicit privilege escalation.

This is the **key to Batitong's overall security**.

---

## 8. Extending the MCP

To add a capability:

1. create a new workflow,
2. or add an MCP tool,
3. restart the MCP server.

No change is required on the agent side.

---

## 9. Why this design is robust

- clear separation between AI and execution,
- full auditability,
- controlled extensibility,
- a major reduction in risk.

---

## 10. Summary

The MCP is:
- the **execution core** of Batitong,
- the **security barrier**,
- the primary extension point.

---

To understand the Toolbox and full PGRS pipeline, see [Full Documentation — Toolbox](full.md#vi-toolbox).