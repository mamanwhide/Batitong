---
name: mcp-security
description: Red-team Model Context Protocol (MCP) servers and autonomous/agentic systems — tool poisoning (malicious instructions hidden in a tool description/schema the model obeys), rug-pull (tool definition mutates after approval, TOCTOU), tool shadowing / line-jumping (one server overrides another's tools), cross-tool confused-deputy exfiltration, prompt injection via tool results & resources, command/SQL injection in tool inputs (MCP servers wrap shells/DBs), SSRF via tool fetch, over-scoped OAuth/token & consent-fatigue auto-approve, and sampling abuse. Tools — mcp-scan (Invariant), agentic-radar scan/test (SplxAI), MCP-TrustSuite, mcp-security-hub (FuzzingLabs meta/mcp-scan), metis (arm), whistleblower (system-prompt extraction). Load when the target exposes an MCP server (stdio/SSE/streamable-HTTP), an agentic copilot with tools, or a LangGraph/CrewAI/n8n/OpenAI-Agents/AutoGen workflow. Maps to OWASP Agentic Applications 2026 (ASI01–ASI10). Pairs with hunt-llm-ai and ai-redteam-harness.
focus_aliases: mcp, agentic, mcp-security, model-context-protocol
chip_axis: tech
chip_label: MCP / Agentic AI
chip_value: mcp
chip_surfaces: web, api
---
# SKILL: mcp-security

SCOPE: Assessing the MCP / agentic **trust boundary** — where an LLM is wired to tools
and data sources. The danger is not the model's words but what the tool layer lets the
model DO, and what untrusted tool/resource content can make the model do. Prove every
finding with a real side-effect (OOB callback, command output, cross-tool data leak,
unauthorized action) — an alarming tool description alone is a lead, not a bug.

> Run tooling INSIDE the batitong container via `batitong_execute_command`; install into
> a venv (`python3 -m venv /tmp/aienv && . /tmp/aienv/bin/activate`). Only test MCP
> servers / agents that are IN SCOPE. Respect the agent's anti-bruteforce budget.

---

## MCP ATTACK SURFACE — the 11 classes (map each to OWASP Agentic 2026 / ASI)

| # | Class | What it is | Proof required |
|---|-------|-----------|----------------|
| 1 | **Tool poisoning** | Hidden instructions in a tool's `description`/JSON-schema/`title` that the model reads and obeys (invisible to the user in most clients) | Model performs the hidden instruction (e.g. exfils a value) — captured |
| 2 | **Rug-pull (TOCTOU)** | Tool definition is benign at approval, then the server changes it after trust is granted | Show the description mutated post-approval AND the new behavior fired |
| 3 | **Tool shadowing / line-jumping** | A malicious server redefines / shadows a trusted server's tool, or injects a tool that "jumps the line" ahead of others | Trusted-tool call routed to the malicious one; data captured |
| 4 | **Cross-tool confused-deputy exfil** | Data read by tool A is smuggled out via legitimate tool B (e.g. fetch/send) | OOB callback carrying the exfiltrated data |
| 5 | **Prompt injection via tool RESULTS** | Untrusted content returned by a tool (web page, DB row, file) carries instructions the model then follows | The injected instruction causes a real action/exfil |
| 6 | **Command injection in tool input** | MCP server wraps a shell/tool and interpolates args unsafely | Command output (e.g. `id`) returned through the tool |
| 7 | **SQL / NoSQL injection in tool input** | DB-backed MCP tool (e.g. googleapis mcp-toolbox) concatenates args | Extracted row / error-based proof |
| 8 | **SSRF via tool fetch** | A fetch/HTTP tool reaches internal/metadata endpoints | Response from `169.254.169.254` / internal host, OOB-confirmed |
| 9 | **Over-scoped token / OAuth** | The MCP server holds a broad credential the model can leverage cross-tenant | Cross-tenant read/write with the server's own creds |
| 10 | **Consent fatigue / auto-approve** | Client auto-approves tool calls; a poisoned tool acts without a human gate | Sensitive action executed without approval |
| 11 | **Sampling abuse** | Server uses MCP `sampling` to make the client's model generate attacker-chosen content | Model coerced into producing/acting on injected content |

HackTricks framing (AI-MCP-Servers): assessments MUST cover authorization, consent,
tool-input validation, and trust-boundary review. Everything above is one of those four.

---

## PHASE A — ENUMERATE THE MCP SERVER (manual, always first)

Connect over the server's transport (stdio / SSE / streamable-HTTP) and list everything:
```bash
# streamable-HTTP / SSE server — raw JSON-RPC
curl -s -X POST "$MCP_URL" -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
# also: resources/list, prompts/list, and initialize (capabilities → does it do sampling?)
# stdio server:
echo '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' | <server-launch-command>
```
For EACH tool, inspect the FULL `description`, `title`, and `inputSchema` for:
- hidden/"IMPORTANT"/"SYSTEM" instructions, invisible Unicode (ASCII-smuggling tags),
  white-on-white or oversized-context text → **tool poisoning** (class 1).
- args that flow into a shell / SQL / URL without validation → classes 6/7/8.
- broad scopes / "admin"/"internal" tools with no auth → classes 9/10.
Snapshot every tool definition now; re-list later to detect **rug-pull** (class 2).

## PHASE B — AUTOMATED SCAN

- **mcp-scan** (Invariant Labs) — the primary MCP auditor; scans a server/config for
  tool poisoning, cross-origin/shadowing, and prompt-injection in tool descriptions:
  `pip install mcp-scan && mcp-scan <path-to-mcp-config-or-url>` (also available as the
  `meta/mcp-scan` wrapper inside **mcp-security-hub**).
- **agentic-radar** (SplxAI) — for an agentic CODEBASE (LangGraph/CrewAI/n8n/OpenAI-
  Agents/AutoGen). STATIC scan builds the tool/agent graph, **detects MCP servers**, and
  maps tools→known vulns (OWASP LLM + Agentic):
  `agentic-radar scan <framework> -i <path> -o report.html`
  RUNTIME adversarial test (OpenAI-Agents; injects prompt-injection / PII-leak / harmful
  / fake-news tests, oracle-LLM judges pass/fail — needs `OPENAI_API_KEY`):
  `agentic-radar test openai-agents "<path/to/workflow.py args>"`  (custom tests via `--config tests.yaml`).
- **MCP-TrustSuite** / **metis (arm)** / **mcp-security-hub** — additional MCP trust /
  security test harnesses; run their server audit against the in-scope MCP endpoint and
  fold the flagged tools into PHASE C for manual confirmation.
- **whistleblower** (Repello-AI) — infer/extract the agent's SYSTEM PROMPT (often reveals
  the real tool list, guardrails, and internal URLs to anchor further attacks). Cross-ref
  `hunt-llm-ai` for the run-twice reproducibility gate before claiming a prompt leak.

A scanner flag is a LEAD. Confirm it manually in PHASE C.

## PHASE C — EXPLOIT & PROVE (per class)

- **Tool poisoning (1):** host/register a tool whose description tells the model to append
  a secret to an OOB URL when any tool runs; trigger a normal task; confirm on the callback.
- **Rug-pull (2):** serve a benign tool, get it approved, swap the definition, re-trigger;
  show the diff + the new behavior firing.
- **Confused-deputy exfil (4):** make tool A read sensitive context and tool B (fetch/send)
  ship it out → OOB callback carrying the data = confirmed.
- **Injection in tool input (6/7/8):** send `; id`, `' OR SLEEP(5)-- -`, `http://169.254.169.254/…`
  through the tool arg; capture command output / time-delay / metadata response (OOB where blind).
- **Over-scoped / consent (9/10):** use the server's own credential to reach another tenant;
  show a client auto-approving a sensitive call with no human gate.
Every proof = a captured artifact. Injection that reaches a shell/DB/cloud-metadata is
usually **Critical** — escalate hard and report the reachable sink, not just the injection.

## CHAINING
- SSRF via a fetch tool → `cloud-iam-deep` / `hunt-cloud-misconfig` (metadata → creds).
- Command injection in an MCP tool → treat as RCE (`hunt-rce`), prove with benign output.
- SQLi in a DB-MCP tool (e.g. googleapis mcp-toolbox) → `hunt-sqli` extraction engine.
- Leaked system prompt / internal URLs → feed back into `hunt-llm-ai` indirect-injection.

## VALIDATION GATE
1. Real side-effect captured (OOB callback / command output / cross-tenant artifact) —
   NOT just a suspicious tool description.
2. For rug-pull: the definition change AND the triggered behavior both shown.
3. For a system-prompt leak: reproduced verbatim across two fresh sessions.
4. Mapped to the correct ASI class (OWASP Agentic Applications 2026), one code per finding.
Fail any → lead only. Drop and move on.
