# Changelog

All notable changes to Batitong are documented in this file.

The format loosely follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this
project uses [Semantic Versioning](https://semver.org/).

## [1.0.0] — 2026-11-20

Initial public release: the open-source reference implementation of the **Proof-Gated
Reliability Scaffold (PGRS)** pattern, as published in the *Journal of Cyber Security*
(Tech Science Press, Article `TSP_JCS_92226`, [DOI 10.32604/jcs.2026.092226](https://doi.org/10.32604/jcs.2026.092226)).

### Highlights

- **PGRS control plane** — nine deterministic controls (E1–E9: evidence verifier, coverage
  gate, Mixture-of-Agents adjudication, adaptive routing, resilience/fail-over watchdog,
  evidence-gated lesson mining, evaluator-optimizer re-attempt loop, composition advisor,
  active-mandate dispatch) wrapping a zero-cost stochastic LLM executor behind a
  Total-Mediation MCP Boundary. All invariants verified by `Research/audit_novelty.py` (7/7).
- **64 configured agents** (3 engagement-mode orchestrators, 5 functional PGRS roles, 56
  domain/technology specialists) running on **OpenCode `v1.18.35`**, with **43 MCP tools**
  behind a single Total-Mediation boundary.
- **Zero-cost default**: ships against OpenCode's free Zen model tier out of the box, with an
  opt-in local-LLM (Ollama) profile and Bring-Your-Own-Key provider support for operators who
  want a paid model instead.
- **Zen Gateway Session-Rotation Forwarder** (`conf/zen-gateway-forwarder.js`) — fixes a
  confirmed upstream free-tier gateway defect where a reused `x-opencode-session` id causes
  false-positive `429 FreeUsageLimitError` responses on step ≥ 1 of every agentic loop, even
  with real quota headroom.https://ptmaxplus-my.sharepoint.com/:w:/g/personal/aurel_maxplus_co_id/IQCtYcAknT03SZCJ_F7iewuoAcCM1INoB0jp2CIX7fBq_wY?e=nq7Y2y
- **Adaptive proxy chain** (`mcp/api/proxy_pool.py`, Settings → Proxy Chain) — Direct-First,
  TLS-verified HTTP CONNECT proxy escalation for genuine IP/account-level quota exhaustion,
  composed with the session-rotation forwarder via a shared egress ladder. Includes a
  self-healing background watchdog (reactive sentinel-file trigger + proactive TTL/health-floor
  re-verification) so a decayed/dead proxy pool corrects itself without manual intervention.
- **Single Docker Compose stack** — `opencode` (LLM + embedded MCP server), `batitong`
  (isolated Kali-grade offensive toolbox), `web-api` (FastAPI control plane, campaigns/findings/
  reports, SSE/WebSocket live streams), `web-ui` (React Mission Control dashboard), and an
  optional `ollama` profile for a fully offline/local LLM runtime.
- **$E_5$ resilience watchdog**: automatic model fail-over on quota/rate-limit, transport
  error, provider content-filter rejection, stall, or mid-run hang — a launch resolves to
  exactly one live campaign at a time, with session-resume across fail-overs.
- **Dynamic DNS liveness probing** and **build-time Docker daemon DNS guard** for reliable
  builds/launches across roaming networks.
- **CI**: a build-free `Validate` workflow (PGRS novelty validator, agent/skill resource
  mirroring, Python/JS syntax, Docker Compose config, frontend lint/typecheck/test) runs on
  every push and PR.

### Security

- Dashboard authentication gated behind `DASHBOARD_PASSWORD`, loopback-only by default
  (`DASHBOARD_BIND=127.0.0.1`).
- Per-agent `read` tool permission allow-lists cover both absolute and relative path forms
  (fixes a path-format mismatch that silently broke the mandatory byte-exact sub-agent
  dispatch protocol).
- All WebSocket/SSE streams (campaign terminal, launch terminal, mobile logcat) require a
  validated bearer token.
- See [SECURITY.md](SECURITY.md) for the full trust-boundary model and vulnerability
  reporting process.

### Known Limitations

- Rules-of-Engagement / scope boundaries are enforced at the agent-prompt level and via
  toolbox container isolation — not by parsing target hostnames/IPs out of arbitrary shell
  commands at the MCP executor layer. See README.md § Responsible Use.
- The free auto-harvested public proxy pool (Proxy Chain → Refresh) is a last-resort safety
  net, not a primary mitigation — most free public proxies are shared/abused and may already
  be quota-exhausted. A dedicated custom proxy is recommended for `proxy_chain` mode to be
  reliably effective.

[1.0.0]: https://github.com/mamanwhide/Batitong/releases/tag/v1.0.0
