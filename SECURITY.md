# Security Policy

Batitong is an **offensive-security orchestration platform**. Its intended "threat model" is
inverted from most software: the tool itself is designed to execute real exploitation tooling
against targets *you* specify, inside an isolated container. This document covers two distinct
concerns — vulnerabilities in Batitong's own code, and the safe-use boundaries operators must
respect.

## Reporting a Vulnerability in Batitong

If you find a vulnerability in Batitong's own control plane (e.g. an authentication bypass in
the web dashboard, a container escape, an MCP boundary violation, a path that lets the LLM
agent act outside its sandboxed toolbox, or a secret-handling flaw), please report it
privately rather than opening a public issue:

1. Open a [GitHub Security Advisory](https://github.com/mamanwhide/Batitong/security/advisories/new)
   for this repository (preferred — keeps the report private until a fix ships), or
2. Email the maintainer listed on the GitHub profile with a clear reproduction.

Please include: affected version/commit, a minimal reproduction, and the impact you believe it
has. We aim to acknowledge reports within 5 business days.

**Please do not** test discovered vulnerabilities against third-party infrastructure, and do
not disclose publicly until a fix is released.

## Supported Versions

| Version | Supported |
|---|---|
| `v1.x` (latest) | [Y] |
| Pre-release / `main` snapshots | Best-effort only |

## Known Architectural Trust Boundaries

These are **not** vulnerabilities in the traditional sense — they are documented, intentional
(or currently unresolved) trust boundaries an operator must understand before deployment. See
also [README.md § Responsible Use](README.md#responsible-use).

- **Scope/Rules-of-Engagement enforcement is advisory, not code-enforced.** The MCP tool
  executor (`mcp/src/tools/core/executor.py`) allow-lists tool *names* and blocks a known set of
  destructive command *patterns* — it does not parse a command's embedded hostnames/IPs against
  the active campaign's declared scope. A prompt-injected or misbehaving model could issue an
  out-of-scope command that still passes these checks. **Operators must actively supervise live
  campaigns** (the dashboard streams every command in real time) and only target infrastructure
  they are authorized to test.
- **The `batitong` toolbox container runs as root with host networking and a mounted Docker
  socket**, by design — this is what lets it reach local CDP/ADB endpoints and execute
  arbitrary offensive-security tooling. Do not run Batitong on a host you don't trust the
  campaign operator to have root on.
- **The web dashboard has no authentication by default** (`DASHBOARD_PASSWORD` unset). It is
  bound to `127.0.0.1` only by default (see `docker-compose.yml` / `.env.example`) — do **not**
  change `DASHBOARD_BIND` to a non-loopback address without first setting a strong
  `DASHBOARD_PASSWORD`.
- **Free-tier LLM gateway traffic may be routed through third-party proxy exits** when the
  Settings → Proxy Chain feature is enabled in `proxy_chain` mode — only enable this with
  proxies you trust, or supply your own via the Custom Proxies field.

## Dependency Security

Container images and Python/Node dependencies are pinned where practical
(`Dockerfile`, `Dockerfile.opencode`, `requirements.txt`, `package-lock.json`). Dependabot /
`pip-audit` / `npm audit` style scanning is welcomed as a contribution — see
[CONTRIBUTING.md](CONTRIBUTING.md).
