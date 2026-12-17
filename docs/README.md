# Batitong Documentation

Reference documentation for **Batitong**, the open-source reference implementation of the **Proof-Gated Reliability Scaffold (PGRS)** architectural pattern (*Journal of Cyber Security*, Article `TSP_JCS_92226`, DOI: `10.32604/jcs.2026.092226`), running on **OpenCode `v1.18.35`**. Kept consistent with the project [README](../README.md).

## Documents

| Document | Description |
|---|---|
| [Full Documentation](full.md) | Complete operator & architecture guide: OpenCode `v1.18.35` zero-cost runtime, `local-llm` / Ollama, Web UI Launch-Form API keys, GPU setup, PGRS controls ($E_1$–$E_6$), agents, toolbox, and MCP workflows. |
| [MCP (Model Context Protocol)](mcp.md) | The Batitong MCP server as the Total-Mediation security and execution boundary ($\mu$), PGRS containment invariants, exposed tools, and workflows. |
| [InternalAllTheThings Review Ledger](iatt-source-review-status.md) | Source review ledger, seven loadable assessment guides, agent integration, and offline validation. |
| [Frontend Web Design Specification](frontend-design.md) | Design specification for the Mission Control web console: information architecture, UX flows, HUD visual system, component model, and API contract. |
| [Rebuild and Troubleshooting](rebuild-and-troubleshooting.md) | Stack recovery (`./install.sh`, `scripts/update-default-stack.cjs`), live bind-mounts vs rebuilds, and single-live-campaign fallback recovery. |
| [Architecture Benchmark](architecture-benchmark.md) | Comparison against sibling projects (NetScan, Cairn, ARTEX, minimind, zvec) and a prioritized, additive roadmap for offensive scale without regressing PGRS. |
| [Campaign Runtime](campaign-runtime.md) | Phase 0 contract + Phase 1 implementation of the durable retest scheduler, launch admission, quota governor, and auto-retest policy. |
| [Campaign Blackboard](blackboard.md) | Phase 2A facts/intents/hints work graph with lease fencing, safe fact projection, MCP tools, and the dashboard Blackboard tab. The Phase 2B OpenCode gate is documented as optional/experimental due to an upstream plugin-loader hang. |
| [Mode & Domain Gap Analysis](mode-domain-gap-analysis.md) | Comparison of the 3 latest campaigns (pentest + bug bounty, two domains) plus the redteam addendum: coverage/memory/chain/cleanup/report/scope gaps, implemented hardening, and prioritized next steps. |
| [Redaction & User Visibility](redaction-user-visibility.md) | Audit of provider-only masking vs user-visible raw evidence: terminal/CLI detokenization, log correlation, agent-placeholder rejection, and the raw-data rules. |

## Architecture & Web Console Visuals

| Asset | File |
|---|---|
| Reference Implementation (Multi-Container Topology & Pipeline) | [Batitong-Arch.png](pics/PGRS-architecture.png) |
| Mission Control dashboard | [dashboard.png](pics/dashboard.png) |
| Campaigns list | [campaigns.png](pics/campaigns.png) |
| Campaign detail | [campaign-detail.png](pics/campaign-detail.png) |
| Findings | [findings.png](pics/findings.png) |
| Report | [report.png](pics/report.png) |
| Interactive Prompt | [prompt.png](pics/prompt.png) |
| Launch | [launch.png](pics/launch.png) |
| Settings (capability catalog) | [settings-capabilities.png](pics/settings-capabilities.png) |

The screenshots and diagrams above are stored in [pics/](pics/) and are referenced from the project [README](../README.md).
