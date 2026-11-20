---
name: burp-dynamic-analysis
description: Drive Burp Suite for AUTHORIZED dynamic (DAST) analysis via the Burp MCP integration, constrained to an operator-defined scope. Use when a Burp MCP server is connected (Settings → MCP Integrations) and the engagement needs live proxy-driven testing: reading proxy/HTTP history, defining/enforcing target scope, launching scoped active scans, replaying and mutating requests (repeater/intruder-style), triaging Burp-reported issues, and correlating them with batitong findings. Complements the static/recon skills with real interception-based dynamic testing. Pairs with web-* and hunt-* skills (Burp confirms/exploits what they surface) and respects the same RoE/scope as the campaign.
sources: PortSwigger-Burp-MCP, DAST-methodology
report_count: 0
---

## When to use
A Burp Suite MCP server is connected to opencode (its tools appear alongside batitong's).
The operator enabled it in **Settings → MCP Integrations** with a URL and, usually, a **scope**.
Use for live, proxy-driven dynamic testing of in-scope web/API targets.

## Step 0 — Read + enforce the operator scope (MANDATORY)
The dashboard writes the operator's MCP integrations to
`/root/.config/opencode/mcp-integrations.json` as `{"servers": [ {id, transport, url, scope, ...} ]}`.
BEFORE any active action:
1. Read that file; find the Burp server entry (its `id` is usually `burp`, or the one whose
   URL is the Burp MCP endpoint) and treat its `scope` field as the authoritative allow-list
   (fall back to the campaign TARGET/TARGETS/OUT if empty).
2. Use the Burp MCP scope tools to **set Burp's target scope** to exactly those hosts/URLs,
   and confirm **OUT-of-scope** assets are excluded. Never scan or actively test anything
   outside this scope — Burp active scan + intruder are intrusive.
3. If the requested action would touch an out-of-scope host → refuse and report the boundary.

## Step 1 — Passive first (proxy/history)
- Pull **proxy HTTP history** / sitemap via the Burp MCP tools. Map endpoints, params,
  auth flows, tokens, cookies, and interesting responses WITHOUT sending new traffic.
- Identify candidate issues from passive signals (reflected params, verbose errors,
  missing security headers, mixed content, sensitive data in responses).

## Step 2 — Scoped active testing
- Launch **active scan** only on in-scope URLs; prefer targeted per-endpoint scans over
  whole-site sprays. Watch for WAF/rate-limit (honor `bypass-evasion` limits — stop on 429/403 bursts).
- **Replay + mutate** promising requests (repeater-style) to confirm vulns manually:
  IDOR (swap IDs), auth bypass (drop/alter tokens), injection (sqli/xss/ssti/cmd), SSRF,
  business-logic. Use small, bounded intruder-style fuzzing (respect anti-bruteforce caps).
- Pull **Burp-reported issues**, then MANUALLY validate each (Burp findings are leads, not proof).

## Step 3 — Correlate + prove
- Cross-reference Burp issues with batitong recon/hunt findings (same endpoint/param) to
  build a confirmed, exploited finding with a reproducible request/response pair.
- Capture the exact request + response (and any exfiltrated/altered data) as evidence.

## Step 4 — Push findings (do NOT finalize)
- Push confirmed findings via `dashboard_push_finding()` with the Burp evidence.
- As a sub-capability you do NOT finalize the campaign — the orchestrator owns the report.

## Discipline
- Scope is sacred: everything active stays inside the operator scope / campaign scope.
- Burp issue ≠ vulnerability until you reproduce it. Prove with a concrete request/response.
- Respect the campaign NOISE/RoE and the anti-bruteforce/firewall limits from the harness.
- Tear down: leave Burp scope/state clean; don't leave intruder attacks running.

## References
- PortSwigger Burp Suite MCP Server (tools: proxy history, scope, scanner, repeater,
  intruder, issues). Burp DAST methodology; OWASP WSTG for technique depth.
