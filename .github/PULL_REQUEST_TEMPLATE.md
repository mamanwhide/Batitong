<!--
Thanks for contributing to Batitong! Please fill out the sections below —
see CONTRIBUTING.md for the full guide.
-->

## What does this change?

<!-- One or two sentences: what, and why. -->

## Type of change

- [ ] Bug fix
- [ ] New specialist agent / MCP tool / workflow / skill
- [ ] Documentation
- [ ] Refactor / internal
- [ ] Other (describe above)

## Checklist

- [ ] Ran the relevant validators (`python3 Research/audit_novelty.py`,
      `node scripts/validate-iatt-resources.cjs`, `docker compose config -q`) — all pass
- [ ] If I added/renamed an agent, MCP tool, or Compose service, I updated the matching
      counts/names in `README.md` / `docs/full.md` / `batitong-architecture.json`
- [ ] No real target hostnames/IPs, credentials, or `mcp/data/` content included in this PR
- [ ] If this touches the MCP executor allow-list, permission model, or an agent's Rules of
      Engagement, I called that out explicitly below

## Rules-of-Engagement / scope impact (if any)

<!-- Does this change what the toolbox/agents are capable of doing, or how scope is enforced? -->
