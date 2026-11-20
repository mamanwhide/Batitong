# Contributing to Batitong

Thanks for your interest in contributing! Batitong is the open-source reference
implementation of the **Proof-Gated Reliability Scaffold (PGRS)** pattern
([Journal of Cyber Security, Article `TSP_JCS_92226`](https://doi.org/10.32604/jcs.2026.092226)).
Contributions that extend the agent fleet, harden the MCP boundary, or improve
documentation/reproducibility are especially welcome.

## Before You Start

- Read [README.md § Responsible Use](README.md#responsible-use) and
  [SECURITY.md](SECURITY.md) — this is an offensive-security tool; every contribution must
  keep the sandboxing/scope-supervision model intact rather than weaken it.
- Found a security issue in Batitong's own code (not a pentest finding from using the tool)?
  Follow [SECURITY.md](SECURITY.md)'s private reporting process instead of opening a public
  issue/PR.

## Ways to Contribute

| Area | Where |
|---|---|
| New specialist agent | `conf/agents/<name>.md` (mirror into `batitong-settings/agents/` for local dev — see below) |
| New offensive-security tool integration | `Dockerfile` / `setup*.sh`, then expose it via the MCP executor allow-list (`mcp/src/tools/core/executor.py`) |
| New reconnaissance/exploitation workflow | `mcp/src/tools/workflows/` — see [`mcp/WORKFLOW_GUIDE.md`](mcp/WORKFLOW_GUIDE.md) |
| Skill knowledge (technique reference consulted on demand) | `conf/skills/<name>/SKILL.md` |
| Dashboard / frontend | `frontend/src/` (React + TypeScript + Vite) |
| Control-plane / API | `mcp/api/http_server.py`, `mcp/api/*.py` (FastAPI) |
| Documentation | `README.md`, `docs/full.md`, `docs/rebuild-and-troubleshooting.md` |

## Local Development Setup

```bash
git clone https://github.com/mamanwhide/Batitong.git
cd Batitong
cp -n .env.example .env         # set DASHBOARD_PASSWORD for the Mission Control UI
./install-dev.sh                # dev-mode build (docker-compose-dev.yml) with live bind-mounts
```

`install-dev.sh` builds against `docker-compose-dev.yml`, which bind-mounts `mcp/src`,
`mcp/api`, `frontend/src`, `conf/agents/`, and `conf/skills/` straight from your working tree —
most changes take effect on a container restart, no image rebuild needed. For a
production-parity build instead, use `docker compose up -d --build` (see README.md
Installation).

See [docs/rebuild-and-troubleshooting.md](docs/rebuild-and-troubleshooting.md) for the full
rebuild/recreate/debugging reference, and [docs/full.md](docs/full.md) for the architecture
deep-dive.

## Before Opening a Pull Request

Run the existing validators — they check the invariants this project's novelty claims (and the
published paper) depend on, and they're fast:

```bash
python3 Research/audit_novelty.py            # PGRS invariant checks (expects 7/7 VERIFIED)
node scripts/validate-iatt-resources.cjs     # skill/agent resource mirroring checks
docker compose config -q                     # Compose file syntax
```

For Python changes: `python3 -m py_compile <file>` (or `python3 -c "import ast; ast.parse(open('<file>').read())"`)
at minimum; for JS/TS changes in `frontend/` or `conf/*.js`: `node --check <file>` and, where a
test suite exists, `npm test`.

If you add or rename an agent, MCP tool, or docker-compose service, please also update the
corresponding counts/names in `README.md`, `docs/full.md`, and `batitong-architecture.json` —
`Research/audit_novelty.py` and `scripts/validate-iatt-resources.cjs` cross-check several of
these, but not all of them yet.

## Commit / PR Conventions

- Keep commits focused; prefer `type(scope): summary` style messages (`fix:`, `feat:`,
  `docs:`, `audit:`, …) consistent with existing history.
- Describe *what changed and why* in the PR body — for agent/skill additions, include what
  real-world technique/CVE class it covers and any RoE implications.
- Never commit anything under `mcp/data/`, `batitong-settings/opencode.db*`,
  `batitong-settings/model-providers.json`, `.env`, or `.opencode.env` — these are
  `.gitignore`d for a reason (live engagement data / runtime secrets). If your change needs a
  new generated-artifact directory, add it to `.gitignore` in the same PR.

## License

By contributing, you agree your contributions are licensed under the project's
[GNU GPL v3.0](LICENSE).
