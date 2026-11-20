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

## Architecture & Web Console Visuals

| Asset | File |
|---|---|
| Reference Implementation (Multi-Container Topology & Pipeline) | [Batitong-Arch.png](pics/Batitong-Arch.png) |
| Mission Control dashboard | [dashboard.png](pics/dashboard.png) |
| Campaigns list | [campaigns.png](pics/campaigns.png) |
| Campaign detail | [campaign-detail.png](pics/campaign-detail.png) |
| Findings | [findings.png](pics/findings.png) |
| Report | [report.png](pics/report.png) |
| Interactive Prompt | [prompt.png](pics/prompt.png) |
| Launch | [launch.png](pics/launch.png) |
| Settings (capability catalog) | [settings-capabilities.png](pics/settings-capabilities.png) |

The screenshots and diagrams above are stored in [pics/](pics/) and are referenced from the project [README](../README.md).
