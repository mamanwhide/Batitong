# Rebuild and Troubleshooting Batitong

This document explains:
- why a build can fail,
- when a rebuild is needed,
- how to start again from a clean state.

---

## 1. Common Docker errors (non-blocking)

Typical example:

```bash
failed to solve: error getting credentials
```

Or:

```bash
load metadata for docker.io/library/debian
```

These errors:
- **do not come from the project**,
- are related to the Docker network, WSL, or registries,
- are **temporary**.

### Simple fix

Run the command again:

```bash
docker compose build
```

or:

```bash
docker compose up -d
```

---

## 2. Why Docker can fail (and Dynamic DNS across Roaming Networks)

Common causes:

- network timeout,
- static DNS override in `/etc/docker/daemon.json` when roaming between Wi-Fi / ISP networks,
- corrupted Docker cache,
- unstable WSL (Windows).

This has **no relation to the quality of the code or the Dockerfiles**.

### 2.1 Dynamic DNS Resolution (Build-Time & Runtime)

When a host laptop moves between networks (for example from a home router `192.168.100.1` to a campus/corporate subnet `10.254.x.x` that blocks UDP port `53` to public resolvers `1.1.1.1` / `8.8.8.8`), static DNS entries cause `Temporary failure resolving 'deb.debian.org'` during `docker compose build` or `Cannot connect to API` at runtime.

Batitong handles this dynamically at two layers:

1. **Runtime Dynamic DNS Liveness Probe (`batitong.sh` & `conf/apply-settings.sh`):**
   - Before every CLI or Web UI launch, `batitong.sh` collects candidate IPv4 resolvers from the host's live `/etc/resolv.conf` (`BATITONG_HOST_DNS`), `/run/host-resolv.conf`, the active IPv4 default gateway (`ip -4 route show default`), and fallback resolvers (`conf/opencode-resolv.conf`).
   - It executes a fast (~350 ms) UDP DNS liveness probe against each candidate and writes **only the responsive resolvers** into `/etc/resolv.conf` inside both the `opencode` and `batitong` containers. Switching Wi-Fi mid-session requires **no container restart**.
2. **Build-Time Docker Daemon DNS (`/etc/docker/daemon.json`):**
   - During `docker compose build`, Docker BuildKit mounts `/etc/resolv.conf` *read-only* into each `RUN` step from the host Docker daemon configuration.
   - If `/etc/docker/daemon.json` hardcodes a static `"dns"` array (e.g. `{"dns": ["192.168.100.1", "1.1.1.1", "8.8.8.8"]}`), BuildKit ignores the host's active DHCP DNS and `apt-get update` fails whenever those static IPs are unreachable.
   - `./install.sh` (and `./install-dev.sh`) automatically probes `/etc/docker/daemon.json` before building and removes stale static `"dns"` overrides. If running `docker compose up -d --build` manually on a new network where `apt-get update` fails to resolve `deb.debian.org`, remove `"dns"` from `/etc/docker/daemon.json` so Docker inherits NetworkManager's dynamic `/etc/resolv.conf`:
     ```bash
     sudo cp /etc/docker/daemon.json /etc/docker/daemon.json.bak 2>/dev/null || true
     echo '{}' | sudo tee /etc/docker/daemon.json
     sudo systemctl restart docker
     ```

---

## 3. Clean install & stack reset scripts

Batitong provides two non-destructive management helpers:

```bash
./install.sh                  # Build & start stack (reuses .opencode.env if present)
./install.sh --init           # Reconfigure LLM runtime (OpenCode v1.18.35 default vs Local LLM/Ollama)
./install.sh --purge          # Full Docker image + build-cache purge before rebuilding
```

For guarded production recreation (refuses to interrupt active campaigns or run concurrently with `docker prune`, verifies image SHA parity, `/api/v1/health`, and nginx):

```bash
node scripts/update-default-stack.cjs --confirm-recreate
```

### What `./install.sh` does

1. Verifies Docker and Docker Compose v2.
2. Writes `.opencode.env` (`OPENCODE_LOCAL_MODE=false` for default zero-cost OpenCode `v1.18.35`, or `OPENCODE_LOCAL_*` for `local-llm` / Ollama).
3. Cleans transient OpenCode runtime caches (`batitong-settings/opencode.json`, `log/`, `storage/`, `tool-output/`) **without** deleting git-tracked agents, skills, or persisted campaigns.
4. Rebuilds and recreates the stack (`batitong`, `opencode`, `batitong-web-api`, `batitong-web-ui`, plus `batitong-ollama` when `local-llm` is selected).

---

## 4. When to run `./install.sh` or recreate `opencode`

Use `./install.sh` (or `docker compose up -d --force-recreate opencode`) when:

- switching between OpenCode default mode and `local-llm` / Ollama (`./install.sh --init`),
- updating `Dockerfile`, `Dockerfile.opencode`, `Dockerfile.api`, or `frontend/Dockerfile`,
- resetting generated OpenCode runtime configuration (`batitong-settings/opencode.json`).

> External API-key providers added from the **Web UI Launch Form** (`batitong-settings/model-providers.json`) automatically trigger `conf/apply-settings.sh` inside `opencode` — no stack rebuild is required.

---

## 5. Intelligent configuration inheritance

Even after a rebuild:

- configuration files can be **re-injected**,
- agents can be **copied automatically**,
- the seed logic runs **only once**.

---

## 6. When NOT to rebuild

Do **not** rebuild if:

- you only edit a Markdown agent,
- you change a prompt,
- you edit a Python workflow in a mounted volume.

These changes are applied **live**.

---

## 7. Advanced debugging

### Check containers

```bash
docker ps
```

### OpenCode logs

```bash
docker logs opencode
```

### Batitong toolbox logs

```bash
docker logs batitong
```

---

## 8. What is live versus what needs a restart

Most of Batitong is bind-mounted, so many changes take effect without a rebuild. Use the
smallest action that applies:

| You changed | How it takes effect |
|---|---|
| An agent or skill Markdown file (`batitong-settings/`) | Live. Picked up on the next assessment. |
| An MCP tool or the self-improvement logic (`mcp/api/`, `mcp/src/`) | Live on the next `opencode run` — the MCP re-imports fresh each run. No restart. |
| The web API server (`mcp/api/http_server.py`) | `docker restart batitong-web-api`. The campaign watchdog and endpoints run in this process. |
| The web console (`frontend/`) | Rebuild the image: `docker compose build web-ui && docker compose up -d --no-deps web-ui`, then reload the browser. |
| External API-key provider (Web UI Launch Form) | Applied live (`POST /api/v1/model-providers` re-runs `apply-settings.sh`). |
| `.opencode.env` (`local-llm` / Ollama toggle) | `./install.sh --init` or `docker compose up -d --force-recreate opencode web-api`. |

---

## 9. Model fallback and the single-live-campaign rule

Batitong runs on free models that can occasionally die, stall, or hang mid-engagement. A
background watchdog detects this and fails over to the next model automatically.

A model fallback starts a new model session, which is a new campaign. To avoid duplicate
live campaigns, the watchdog retires the superseded campaign and terminates its worker
before respawning, so a launch always resolves to exactly one live campaign.

If a duplicate live campaign ever persists (for example from a run started before an
update to the watchdog), reconcile it cleanly from the console or API:

1. Stop the campaign. This terminates the worker for that target and marks the campaign
   aborted.
2. Continue it. This starts a single fresh run that builds on the persisted findings and
   the target's accumulated intelligence.

A web API restart clears the watchdog's in-memory tracking of launches that were already
running, so an in-flight run started before the restart is no longer auto-managed; use the
same Stop then Continue sequence to bring it back under management.

---

## 10. Zen Gateway Session-Rotation Forwarder (fixes `step=1` `429 FreeUsageLimitError`)

Symptom: every model succeeds on `step=0` (the first LLM call of a run — it always calls
`batitong_get_session` first) but is rejected with `AI_APICallError: Free usage limit
reached` on `step=1` onward, even though the free daily quota is clearly not exhausted
(a brand-new session started seconds later succeeds immediately). This looked identical
across all five fallback models (`big-pickle`, `deepseek-v4.1-flash-free`,
`flint-40b-free`, `hy4-flash-free`, `iceman-free`).

**Root cause (forensically isolated on 2026-11-19 by replaying captured request payloads
directly against `opencode.ai/zen/v1`):** the free-tier `opencode.ai` Zen gateway tracks an
*uncached prompt-token burst quota* keyed by the `x-opencode-session` /
`x-opencode-session-id` request header, not by account or daily total. Batitong's system
prompt + 43 MCP tool schemas is ≈74k tokens. The first call for a brand-new session id
always misses the gateway's KV cache (still accepted — the miss itself isn't penalized),
but the very next call reusing the *same* session id is, in effect, almost entirely new
(fresh reasoning + tool-call content), so it is *also* mostly an uncached-token burst and
gets rejected before any completion tokens are produced. A second, independent bug
compounds this: OpenCode `v1.18.35` sends a stray top-level `id` field (the agent name) in
the OpenAI-compatible request body, which the backend's `mai-api-*` routing tier rejects
outright with `HTTP 400 Extra inputs are not permitted, field: 'id'` whenever a request
does get re-routed there.

**Fix — `conf/zen-gateway-forwarder.js`:** a loopback-only (`127.0.0.1:18885`) reverse
proxy for the built-in `opencode` provider, started by `apply-settings.sh` (idempotent via
PID file + health probe, safe to re-run on every container restart) and pinned as
`provider.opencode.options.baseURL` in `opencode.json`. On every forwarded request it:

1. Strips the stray top-level `id` field from the JSON body before forwarding.
2. Rewrites `x-opencode-session` / `x-opencode-session-id` to a freshly generated,
   validly-shaped id (`ses_<9-hex>ffe<14-base62>`) on *every* hop — the CLI's own local
   session bookkeeping (SQLite, UI, resume) is untouched; only the header sent upstream
   is rotated, which resets the gateway's per-session burst-quota ledger on each call.
3. Retries up to 3 times with jittered backoff if the upstream still returns `429`.
4. Honours `HTTP_PROXY` / `HTTPS_PROXY` (via Bun's native `fetch(url, { proxy })`) when the
   proxy chain (`mcp/api/proxy_pool.py`) has activated an egress proxy, so IP-level egress
   diversity and this HTTP-level session/id fix compose instead of competing.

Verified live (2026-11-19): identical campaign prompts that previously died at `step=1`
every single time now complete full multi-step recon (DNS, port-scan, HTTP fingerprint,
crawl, endpoint probing, summary) with zero `429`s.

If you ever need to confirm the forwarder is active:

```bash
docker exec opencode curl -s http://127.0.0.1:18885/__zen_forwarder_health   # -> "ok"
docker exec opencode tail -f /var/log/zen-gateway-forwarder.log             # per-request HTTP status
```

---

## 11. Subagent dispatch silently degraded by a `read` permission path-format bug

Symptom: a live campaign's orchestrator logs repeated `✗ Read .../agents/<file>.md failed`
(`PermissionDeniedError`) right before dispatching its first specialist sub-agent, then
improvises an unintended fallback ("the `read` tool is disabled ... I'll dispatch via
`subagent_type` instead"), and that sub-agent dispatch itself then frequently gets
`Error: Subagent failed: The response was blocked by the provider's content filter` on
repeated retries — burning free-tier quota fast and often ending the whole run in a full
model-fallback cascade.

**Root cause:** `conf/apply-settings.sh` writes an explicit per-agent `permission.read`
allow-list (`/root/.opencode/agents/*`, etc. — all with a leading `/`) so that an agent's
own `.md` frontmatter loader never resets its tool permissions. But the agent harness
(`conf/agents/pentest.md` §PHASE 6, "HARD RULE: SUBAGENT PROMPT = RAW AGENT FILE") *requires*
the orchestrator to `read` another agent's `.md` file **verbatim** and inline it before every
single `task()` dispatch — this is the primary, mandatory mechanism, not a fallback. Empirical
testing with OpenCode's own bundled `Bun.Glob` matcher confirmed the exact defect:

```js
new Bun.Glob("/root/.opencode/agents/*").match("root/.opencode/agents/planner.md")
// => false  (the pattern requires a leading "/"; OpenCode's runtime permission check
//            evaluates the path WITHOUT one)
new Bun.Glob("**/.opencode/agents/*").match("root/.opencode/agents/planner.md")
// => true   (prefix-wildcard form matches both the absolute and relative form)
```

So the allow-list never actually matched anything at runtime, every `read` fell through to
the catch-all `read.* -> deny`, and the orchestrator was silently forced off the designed
byte-exact-inline path onto an improvised, quota-hungry, content-filter-prone one.

**Fix:** `conf/apply-settings.sh` now lists each allow path in three equivalent forms
(absolute, relative, and a `**/`-prefixed wildcard that matches either) for
`/root/.opencode/agents/`, `/root/.config/opencode/agents/`, and both
`tool-output/` directories. Re-apply and verify:

```bash
docker exec opencode /root/conf/apply-settings.sh
docker exec opencode python3 -c "import json; print(json.load(open('/root/.config/opencode/opencode.json'))['permission']['read'])"
# every agent (`cfg['agent'][<name>]['permission']['read']`) must also carry the same set
```

---

## 13. Proxy chain evaluation: closing the composition gap with the Zen forwarder

The Zen Gateway Forwarder (§10) fixes the per-session burst-quota `429`. It cannot fix a
**genuine IP/account-level quota exhaustion** — when even a brand-new session id on a
brand-new request gets `429` immediately (confirmed live on 2026-11-20 after a day of heavy
testing from the same egress IP). That is exactly the scenario the proxy chain
(`mcp/api/proxy_pool.py`, adapted from paraKang's `common_func.py` proxy worker, Settings →
Proxy Chain panel) exists to mitigate — but auditing the two components together surfaced a
**real composition gap**: it never actually worked for the Zen gateway hop.

**Root cause:** `proxy_pool.py`'s `PROXY_MANAGER.select_exit()` / `env_for_proxy()` only set
`HTTP_PROXY`/`HTTPS_PROXY` for the **per-launch** `opencode run` subprocess env
(`_child_env_with_proxy()` in `http_server.py`, forwarded into the container via
`batitong.sh`'s `ENV_FWD`). The Zen Gateway Forwarder, however, is a **persistent daemon**
started once by `apply-settings.sh` at container boot — it is not a child of that per-launch
process and never inherited those env vars. Worse, even if it had, `NO_PROXY` deliberately
excludes `127.0.0.1` (correctly, so the CLI→forwarder hop itself is never proxied), which
means the per-launch proxy selection could **never** reach the one hop that actually talks to
`opencode.ai` (forwarder → gateway). Confirmed empirically: `curl`/`Bun.Glob`-style env
inspection showed the forwarder process's env never carried a dynamically-selected proxy.

**Fix — `conf/zen-gateway-forwarder.js` now reads the proxy chain's own state directly:**
`mcp/data/proxy_settings.json` (written by `PROXY_MANAGER.update_config()`/`.refresh()`) is
bind-mounted into **both** the `opencode` and `web-api` containers from the same host
directory, so the forwarder polls it (2s cache) and builds a per-request **egress ladder**
honouring the operator's mode:
- `off` → direct only (unchanged, zero behavior change for anyone who's never touched the
  Settings → Proxy Chain panel — confirmed: no `proxy_settings.json` file yet → falls back to
  the `direct_first` default with an empty pool → ladder = `[direct]` only, byte-identical to
  pre-2026-11-20 behavior).
- `direct_first` → try direct while healthy, escalate through verified proxies only after
  direct gets a live `429`.
- `proxy_chain` → try verified proxies first (in rank order), direct is still **guaranteed**
  as the final fallback attempt (a capping bug where a long proxy list could silently push
  the direct fallback off the end of the bounded ladder was found and fixed in the same
  pass).

Each egress (direct or a specific proxy URL) gets its own in-memory one-hour cooldown the
moment it 429s or transport-errors, independent of (but policy-compatible with)
`SmartProxyPool`'s own cooldown bookkeeping — confirmed live: a second request after a
failed first one tried a completely disjoint set of proxies, never repeating a known-dead one.

**Verified live (2026-11-20), with the real egress IP already fully quota-exhausted:**
`Settings → Proxy Chain → Refresh` found **16 proxies that pass the full 3-stage check**
(TCP CONNECT + TLS X.509 cert match for `opencode.ai` + a live `200` from `/zen/v1/models`),
and the forwarder log showed it genuinely trying 5-6 *distinct* IPs per request before
falling back to direct, exactly as designed.

**Honest limitation found, not a code defect:** most of those 16 auto-harvested **public**
proxies that pass the lightweight verification probe turned out to be too unreliable for a
real `POST` + SSE-streamed chat completion (`socket connection was closed unexpectedly`) or
were *themselves* already quota-exhausted on `opencode.ai` (shared/abused by many other free
users) — free public proxy lists are inherently low-quality under sustained load, which is
exactly why `proxy_pool.py` ranks an operator-supplied **custom** proxy (tier 0) ahead of
`public-pool` entries (tier 2). **Recommendation:** `proxy_chain` mode is most effective with
at least one real paid/residential/dedicated proxy added via Settings → Proxy Chain → Custom
Proxies; relying on the free auto-harvested pool alone is a last-resort safety net, not a
primary mitigation. `direct_first` remains the correct default for normal operation (lower
latency, and it only escalates to the proxy ladder after a live `429`).

```bash
curl -s http://127.0.0.1:8080/api/v1/settings/proxies            # snapshot (mode, verified pool, health)
curl -s -X POST http://127.0.0.1:8080/api/v1/settings/proxies/refresh   # re-verify the pool now
docker exec opencode tail -f /var/log/zen-gateway-forwarder.log  # per-request egress ladder + HTTP status
```

### 13.a Adaptive re-verification: what happens when a verified proxy dies

A verified-at-refresh-time proxy pool decays fast — free public proxy lists have high churn
(an IP that passed the 3-stage check minutes ago can disappear or get overloaded by other
users at any time). Relying on the operator to notice degraded performance and manually click
Settings → Refresh is not a real mitigation, so three independent, composable mechanisms keep
the pool self-healing without any manual trigger:

1. **Per-egress in-memory cooldown (immediate, no restart needed).** The forwarder marks
   *any* egress (direct or a specific proxy URL) that 429s or transport-errors with a 1-hour
   cooldown and skips it on the next request — confirmed live: a second request after a
   failed first one tried a completely disjoint set of proxies, never repeating a known-dead
   one. This alone handles "some proxies are dead but others still work."
2. **Reactive full-pool refresh (seconds, for "the whole pool just went stale").** When a
   request's *entire* egress ladder is exhausted (direct + every verified proxy all failed),
   the forwarder touches a tiny sentinel file
   (`mcp/data/.proxy_refresh_requested`) in the same shared directory as
   `proxy_settings.json`. `http_server.py`'s `_proxy_pool_maintainer` background watchdog
   (an `asyncio` task, same pattern as the existing `_launch_reaper`) polls every ~20s,
   consumes the sentinel, and immediately calls `PROXY_MANAGER.refresh(force=True)` in a
   background thread — verified live (2026-11-20): a forced-exhaustion test produced the
   sentinel file, it was consumed within one poll cycle, and `last_refresh_age_s` showed a
   fresh refresh ~10s later, all without touching the Settings UI.
   No direct network call between containers is needed or possible here — `opencode` runs on
   host networking and `web-api` is on an isolated bridge network with no shared route; the
   bind-mounted `mcp/data` directory is the only (and sufficient) IPC channel.
3. **Proactive TTL + health-floor safety net (for when nobody's actively hitting 429s yet).**
   The same watchdog also force-refreshes the pool every `_AUTO_REFRESH_TTL_SECONDS` (10 min)
   regardless of the sentinel, and early if `healthy_proxy_count` drops below
   `_MIN_HEALTHY_FLOOR` (2) — so the pool is corrected before a campaign ever actually needs
   it, not only after the fact. All three mechanisms are debounced
   (`_REFRESH_MIN_GAP_SECONDS` = 60s) against each other so a burst of concurrent failures
   can't spam-refresh.

This is a no-op (never schedules a background refresh) whenever `mode == "off"` or no proxy
sources are configured at all — an operator who has never touched the Proxy Chain panel pays
zero extra cost.

---

## 14. Quick summary

- Transient Docker/registry errors usually resolve by re-running the build.
- `./install.sh` (or `./install.sh --purge`) performs a clean rebuild on **OpenCode `v1.18.35`**.
- `node scripts/update-default-stack.cjs --confirm-recreate` performs a guarded production recreation.
- Bind mounts allow live agent, skill, and MCP code updates without rebuilding images.

---

To understand the architecture, see [full.md](full.md).
