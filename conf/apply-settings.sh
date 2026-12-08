#!/usr/bin/env bash
set -euo pipefail

OPENCODE_CONFIG_DIR="/root/.config/opencode"
OPENCODE_CONFIG_FILE="$OPENCODE_CONFIG_DIR/opencode.json"

OPENCODE_SHARE_DIR="/root/.local/share/opencode"
LEGACY_AUTH_FILE="$OPENCODE_SHARE_DIR/auth.json"

fail() { echo "$*" >&2; exit 1; }
log()  { echo "[INIT] $*" >&2; }

#######################################
# DNS bootstrap (IPv4-first, network-agnostic)
#######################################
# opencode runs in network_mode:host. Build /etc/resolv.conf with the host's
# IPv4 resolver(s) FIRST (from /run/host-resolv.conf), followed by public IPv4
# fallbacks (/opt/batitong/opencode-resolv.conf), stripping unreachable IPv6
# nameservers that otherwise stall DNS lookups. Fails open if read-only.
bootstrap_dns() {
  local out="/etc/resolv.conf" host_rc="/run/host-resolv.conf" pub_rc="/opt/batitong/opencode-resolv.conf" tmp
  tmp="$(mktemp 2>/dev/null)" || return 0
  {
    [ -r "$host_rc" ] && grep -E '^[[:space:]]*nameserver[[:space:]]+([0-9]{1,3}\.){3}[0-9]{1,3}[[:space:]]*$' "$host_rc" 2>/dev/null || true
    [ -r "$pub_rc" ]  && grep -E '^[[:space:]]*nameserver' "$pub_rc" 2>/dev/null || true
  } | awk 'NF && !seen[$2]++' > "$tmp" 2>/dev/null || true
  if grep -q '^[[:space:]]*nameserver' "$tmp" 2>/dev/null; then
    printf 'options timeout:2 attempts:2\n' >> "$tmp"
    cat "$tmp" > "$out" 2>/dev/null || log "DNS bootstrap: $out not writable, keeping host-seeded resolver"
  fi
  rm -f "$tmp" 2>/dev/null || true
  log "DNS: $(grep -c '^[[:space:]]*nameserver' "$out" 2>/dev/null || echo 0) nameserver(s) active"
}
bootstrap_dns

#######################################
# Environment (injected via .opencode.env when present)
# Supported runtime substrates:
#   1) OpenCode built-in free models (opencode/*) — default, zero API key
#   2) Local LLM / Ollama (OPENCODE_LOCAL_MODE=true) — opt-in local-llm profile
#   3) Custom OpenAI-compatible API-key providers managed ONLY via the Web UI
#      Launch Form (persisted in batitong-settings/model-providers.json)
#######################################

OPENCODE_MODEL="${OPENCODE_MODEL:-}"

# Local LLM / Ollama vars
OPENCODE_LOCAL_MODE="${OPENCODE_LOCAL_MODE:-false}"
OPENCODE_LOCAL_PROVIDER_ID="${OPENCODE_LOCAL_PROVIDER_ID:-}"
OPENCODE_LOCAL_PROVIDER_NAME="${OPENCODE_LOCAL_PROVIDER_NAME:-Local model}"
OPENCODE_LOCAL_BASE_URL="${OPENCODE_LOCAL_BASE_URL:-}"
OPENCODE_LOCAL_MODEL="${OPENCODE_LOCAL_MODEL:-}"
OPENCODE_LOCAL_API_KEY="${OPENCODE_LOCAL_API_KEY:-}"

# Plane A provider isolation guard. A global proxy in this container would also
# route non-Zen providers (DeepSeek, etc.) through the Zen pool; those must stay
# direct. Warn loudly so a stale .opencode.env cannot silently regress.
if [ -n "${HTTP_PROXY:-}${HTTPS_PROXY:-}${ALL_PROXY:-}${http_proxy:-}${https_proxy:-}${all_proxy:-}" ]; then
  log "WARNING: global HTTP(S)_PROXY detected; non-Zen providers will inherit it. Plane A expects them direct."
fi

#######################################
# LLM egress redaction gateway (non-Zen providers)
#
# The dashboard stores RAW evidence. Provider-bound bodies are tokenized by
# this loopback gateway (and by the Zen forwarder). Start it BEFORE generating
# the provider block; if it cannot become healthy, keep external providers
# DIRECT and log a loud warning so a gateway bug cannot brick campaigns.
#######################################
LLM_REDACT_GATEWAY="${BATITONG_LLM_REDACT_GATEWAY:-1}"
LLM_GATEWAY_PORT="${BATITONG_LLM_GATEWAY_PORT:-18888}"
LLM_GATEWAY_CONFIG="${BATITONG_LLM_GATEWAY_CONFIG:-/opt/batitong/mcp/server/data/llm_egress_providers.json}"
REDACT_WRAP_PROVIDERS=0
if [ "$LLM_REDACT_GATEWAY" = "1" ] && [ -f /root/conf/llm-egress-gateway.js ] && command -v /usr/local/bin/opencode >/dev/null 2>&1; then
  BUN_BE_BUN=1 nohup /usr/local/bin/opencode /root/conf/llm-egress-gateway.js \
    >>/var/log/llm-egress-gateway.log 2>&1 &
  disown || true
  for _ in $(seq 1 20); do
    if curl -fsS --max-time 1 "http://127.0.0.1:${LLM_GATEWAY_PORT}/__health" >/dev/null 2>&1; then
      REDACT_WRAP_PROVIDERS=1
      break
    fi
    sleep 0.15
  done
  if [ "$REDACT_WRAP_PROVIDERS" = "1" ]; then
    log "LLM egress redaction gateway: ready on :${LLM_GATEWAY_PORT}"
  else
    log "WARNING: LLM egress redaction gateway unhealthy; external providers stay DIRECT (unredacted) for this boot."
  fi
fi

#######################################
# Decide model strategy
# Priority: local-llm > explicit opencode/* pin > history-ranked opencode/*
#######################################
USE_LOCAL=false

if [ "${OPENCODE_LOCAL_MODE}" = "true" ] && \
   [ -n "${OPENCODE_LOCAL_PROVIDER_ID:-}" ] && \
   [ -n "${OPENCODE_LOCAL_BASE_URL:-}" ] && \
   [ -n "${OPENCODE_LOCAL_MODEL:-}" ]; then
  USE_LOCAL=true
fi

if [ "$USE_LOCAL" = true ]; then
  FINAL_MODEL="${OPENCODE_LOCAL_PROVIDER_ID}/${OPENCODE_LOCAL_MODEL}"
  log "Using local-llm provider: ${OPENCODE_LOCAL_PROVIDER_NAME} → model: ${FINAL_MODEL}"
  log "Base URL: ${OPENCODE_LOCAL_BASE_URL}"
elif [[ "${OPENCODE_MODEL}" == opencode/* ]]; then
  FINAL_MODEL="${OPENCODE_MODEL}"
  log "Using pinned OpenCode model: ${FINAL_MODEL}"
else
  # Default zero-cost substrate: live `opencode/*` models verified against the
  # live Zen catalog when reachable, ranked by the E4 adaptive routing store
  # (`mcp/data/model_stats.json`, 'global' bucket), defaulting to `opencode/big-pickle`.
  # --pure bypasses external plugins: with a plugin present, `opencode models`
  # hangs in v1.18.35 and the boot-time model roster would silently fall back.
  _ROSTER="$(timeout 15 /usr/local/bin/opencode --pure models opencode 2>/dev/null | tr -d ' \t\r' | grep -iE '^opencode/[a-z0-9._-]+$' || true)"
  FINAL_MODEL="$(
    OC_ROSTER="$_ROSTER" \
    OC_STATS="${DM_MODEL_STATS:-/opt/batitong/mcp/server/data/model_stats.json}" \
    python3 <<'PY' 2>/dev/null || true
import json, os, sys, urllib.request

RETIRED_OR_BROKEN = {
    "opencode/beam-free",
    "opencode/deepseek-v4-flash-free",
    "opencode/ling-3.0-flash-fin-free",
    "opencode/fledge-alpha-free",
}

roster = [
    m for m in os.environ.get("OC_ROSTER", "").splitlines()
    if m.strip() and m.strip() not in RETIRED_OR_BROKEN
]

# Intersect with live Zen catalog when online so stale compiled-in snapshot models
# in v1.18.35 never get selected on a cold container boot.
try:
    req = urllib.request.Request(
        "https://opencode.ai/zen/v1/models",
        headers={"User-Agent": "opencode/1.18.35"},
    )
    with urllib.request.urlopen(req, timeout=5) as resp:
        data = json.loads(resp.read().decode("utf-8", errors="replace"))
    live_zen = {
        f"opencode/{item['id']}"
        for item in (data.get("data") or [])
        if isinstance(item, dict)
        and item.get("id")
        and float(((item.get("cost") or {}).get("text") or {}).get("input", {}).get("price", 0) or 0) == 0
    } - RETIRED_OR_BROKEN
    if live_zen:
        roster = [m for m in roster if m in live_zen] or sorted(live_zen)
except Exception:
    pass

live = set(roster)
MIN_RUNS = 2

best = ""
try:
    sys.path.insert(0, "/opt/batitong/mcp/server")
    from api import live_push
    for r in live_push.get_model_stats().get("global", []):
        m = str(r.get("model", ""))
        if m in live and int(r.get("runs", 0) or 0) >= MIN_RUNS:
            best = m
            break
except Exception:
    best = ""

if not best:
    if "opencode/big-pickle" in live or not live:
        best = "opencode/big-pickle"
    elif "opencode/deepseek-v4.1-flash-free" in live:
        best = "opencode/deepseek-v4.1-flash-free"
    else:
        flash = [m for m in roster if "flash" in m]
        best = (flash or roster)[0]
print(best)
PY
  )"
  [ -z "$FINAL_MODEL" ] && FINAL_MODEL="opencode/big-pickle"
  log "OpenCode default substrate → zero-cost primary model: $FINAL_MODEL"
fi

#######################################
# Create directories, clean legacy auth.json, and ensure OpenCode CLI preamble
# in agent markdown files (OpenCode v1.18.35 autoloads /root/.opencode/agents/*.md
# and /root/.config/opencode/agents/*.md AFTER opencode.json, overwriting prompt).
#######################################
mkdir -p "$OPENCODE_CONFIG_DIR" "$OPENCODE_SHARE_DIR"
rm -f "$LEGACY_AUTH_FILE" "$OPENCODE_CONFIG_DIR/opencode.jsonc"

python3 <<'PY'
import glob, re

PREAMBLE = (
    "You are opencode, an interactive CLI tool that helps users with software engineering tasks. "
    "Use the instructions below and the tools available to you to assist the user.\n\n"
)
for d in ("/root/.opencode/agents", "/root/.config/opencode/agents"):
    for p in sorted(glob.glob(d + "/*.md")):
        if p.endswith("_common-harness.md"):
            continue
        try:
            raw = open(p, encoding="utf-8").read()
        except OSError:
            continue
        m = re.match(r"^(---\r?\n[\s\S]*?\r?\n---\r?\n)", raw)
        if m:
            fm = m.group(1)
            body = raw[m.end():].lstrip("\r\n")
            if not body.startswith("You are opencode, an interactive CLI tool"):
                open(p, "w", encoding="utf-8").write(fm + PREAMBLE + body)
        else:
            body = raw.lstrip("\r\n")
            if not body.startswith("You are opencode, an interactive CLI tool"):
                open(p, "w", encoding="utf-8").write(PREAMBLE + body)
PY

#######################################
# Write opencode.json (ALWAYS)
#######################################

# Build the provider block: optional local-llm/Ollama
# + any API-key providers configured via the Web UI Launch Form (model-providers.json).
PROVIDER_BLOCK=$(
  USE_LOCAL="$USE_LOCAL" \
  OPENCODE_LOCAL_PROVIDER_ID="${OPENCODE_LOCAL_PROVIDER_ID:-}" \
  OPENCODE_LOCAL_PROVIDER_NAME="${OPENCODE_LOCAL_PROVIDER_NAME:-}" \
  OPENCODE_LOCAL_BASE_URL="${OPENCODE_LOCAL_BASE_URL:-}" \
  OPENCODE_LOCAL_MODEL="${OPENCODE_LOCAL_MODEL:-}" \
  OPENCODE_LOCAL_API_KEY="${OPENCODE_LOCAL_API_KEY:-}" \
  PROVIDERS_FILE="$OPENCODE_CONFIG_DIR/model-providers.json" \
  REDACT_WRAP_PROVIDERS="$REDACT_WRAP_PROVIDERS" \
  LLM_GATEWAY_PORT="$LLM_GATEWAY_PORT" \
  LLM_GATEWAY_CONFIG="$LLM_GATEWAY_CONFIG" \
  python3 <<'PY'
import json, os, re
providers = {}
gateway_map = {}
_wrap = os.environ.get("REDACT_WRAP_PROVIDERS") == "1"
_gw_port = os.environ.get("LLM_GATEWAY_PORT", "18888")
_gw_cfg = os.environ.get("LLM_GATEWAY_CONFIG", "")
_local_base = re.compile(r"^https?://(?:localhost|127\.0\.0\.1|\[::1\])(?::|/|$)", re.I)

# 1) Local / Ollama OpenAI-compatible provider (from env)
if os.environ.get("USE_LOCAL") == "true":
    pid = os.environ.get("OPENCODE_LOCAL_PROVIDER_ID", "")
    model = os.environ.get("OPENCODE_LOCAL_MODEL", "")
    if pid and model:
        opts = {"baseURL": os.environ.get("OPENCODE_LOCAL_BASE_URL", "")}
        if os.environ.get("OPENCODE_LOCAL_API_KEY"):
            opts["apiKey"] = os.environ["OPENCODE_LOCAL_API_KEY"]
        providers[pid] = {
            "npm": "@ai-sdk/openai-compatible",
            "name": os.environ.get("OPENCODE_LOCAL_PROVIDER_NAME", pid) or pid,
            "options": opts,
            "models": {model: {"name": model}},
        }

# 2) GUI-added custom providers (paid APIs: OpenRouter / OpenAI / DeepSeek / ...)
_ID = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
try:
    with open(os.environ.get("PROVIDERS_FILE", "")) as f:
        custom = json.load(f)
except Exception:
    custom = []
for p in (custom if isinstance(custom, list) else []):
    pid = str(p.get("id", "")).strip()
    base = str(p.get("baseURL", "")).strip()
    models = [str(m).strip() for m in (p.get("models") or []) if str(m).strip()]
    if not _ID.match(pid) or pid == "opencode" or not base or not models:
        continue
    if _wrap and not _local_base.match(base):
        # Provider-bound traffic goes through the loopback redaction gateway;
        # the original base URL is stored in the gateway's 0600 map.
        gateway_map[pid] = base
        base = f"http://127.0.0.1:{_gw_port}/p/{pid}"
    opts = {"baseURL": base}
    if p.get("apiKey"):
        opts["apiKey"] = str(p["apiKey"])
    providers[pid] = {
        "npm": str(p.get("npm") or "@ai-sdk/openai-compatible"),
        "name": str(p.get("name") or pid),
        "options": opts,
        "models": {m: {"name": m} for m in models},
    }

# 3) Always pin the built-in zero-cost "opencode" (Zen) provider at the local
# loopback Session-Rotation Forwarder (conf/zen-gateway-forwarder.js), which
# fixes two confirmed opencode.ai gateway defects that otherwise abort every
# multi-step campaign at step=1 ("FreeUsageLimitError" burst-quota 429 keyed
# to a reused x-opencode-session id, and a stray top-level `id` field the
# backend rejects with HTTP 400) -- see that file's header for the full
# forensic writeup. Only `options.baseURL` is set so the CLI's built-in
# model catalog / bearer auth for this provider are inherited unchanged.
providers.setdefault("opencode", {}).setdefault("options", {})["baseURL"] = (
    "http://127.0.0.1:" + os.environ.get("BATITONG_ZEN_FORWARDER_PORT", "18885")
)

# Persist the original upstreams for the loopback redaction gateway. Always
# write the file (empty when wrapping is disabled) so a stale mapping from a
# previous boot cannot redirect traffic unexpectedly.
if _gw_cfg:
    try:
        os.makedirs(os.path.dirname(_gw_cfg), exist_ok=True)
        _tmp = _gw_cfg + ".tmp"
        with open(_tmp, "w", encoding="utf-8") as _fh:
            json.dump(gateway_map if _wrap else {}, _fh, indent=2)
        os.chmod(_tmp, 0o600)
        os.replace(_tmp, _gw_cfg)
    except Exception:
        pass

if providers:
    body = json.dumps(providers, indent=2)
    body = "\n".join(("  " + ln) if ln else ln for ln in body.splitlines())
    print(',\n\n  "provider": ' + body.lstrip())
PY
)

cat > "$OPENCODE_CONFIG_FILE" <<EOF
{
  "\$schema": "https://opencode.ai/config.json"${PROVIDER_BLOCK},

  "model": "$FINAL_MODEL",

  "mcp": {
    "batitong": {
      "type": "local",
      "command": ["/usr/local/bin/batitong-mcp"],
      "timeout": 36000000,
      "enabled": true
    }
  },

  "permission": {
    "*": "allow",
    "bash": "deny",
    "edit": "deny",
    "write": "deny",
    "patch": "deny",
    "read": {
      "*": "deny",
      "/root/.opencode/agents/*": "allow",
      "root/.opencode/agents/*": "allow",
      "**/.opencode/agents/*": "allow",
      "/root/.config/opencode/agents/*": "allow",
      "root/.config/opencode/agents/*": "allow",
      "**/.config/opencode/agents/*": "allow",
      "/root/.local/share/opencode/tool-output/*": "allow",
      "root/.local/share/opencode/tool-output/*": "allow",
      "**/.local/share/opencode/tool-output/*": "allow",
      "/root/.config/opencode/tool-output/*": "allow",
      "root/.config/opencode/tool-output/*": "allow",
      "**/.config/opencode/tool-output/*": "allow"
    },
    "glob": "deny",
    "grep": "deny",
    "list": "deny",
    "webfetch": "deny",
    "websearch": "deny"
  },

  "tools": {
    "bash": false,
    "edit": false,
    "write": false,
    "patch": false,
    "read": true,
    "glob": false,
    "grep": false,
    "list": false,
    "webfetch": false,
    "websearch": false
  },

  "agent": {
    "pentest": {
      "model": "$FINAL_MODEL",
      "mcp": ["batitong"],
      "primary": true,
      "prompt_file": "/root/.opencode/agents/pentest.md"
    },

    "redteam": {
      "model": "$FINAL_MODEL",
      "mcp": ["batitong"],
      "primary": true,
      "prompt_file": "/root/.opencode/agents/redteam.md"
    },

    "bugbounty": {
      "model": "$FINAL_MODEL",
      "mcp": ["batitong"],
      "primary": true,
      "prompt_file": "/root/.opencode/agents/bugbounty.md"
    },

    "oracle": {
      "model": "$FINAL_MODEL",
      "mcp": [],
      "primary": true,
      "prompt_file": "/root/.opencode/agents/oracle.md"
    },

    "active-directory": {
      "model": "$FINAL_MODEL",
      "mcp": ["batitong"],
      "secondary": true,
      "prompt_file": "/root/.opencode/agents/ad.md"
    },

    "aspnet": {
      "model": "$FINAL_MODEL",
      "mcp": ["batitong"],
      "secondary": true,
      "prompt_file": "/root/.opencode/agents/aspnet.md"
    },

    "python-flask": {
      "model": "$FINAL_MODEL",
      "mcp": ["batitong"],
      "secondary": true,
      "prompt_file": "/root/.opencode/agents/flask.md"
    },

    "graphql": {
      "model": "$FINAL_MODEL",
      "mcp": ["batitong"],
      "secondary": true,
      "prompt_file": "/root/.opencode/agents/graphql.md"
    },

    "mobile": {
      "model": "$FINAL_MODEL",
      "mcp": ["batitong"],
      "secondary": true,
      "prompt_file": "/root/.opencode/agents/mobile.md"
    },

    "ai-security": {
      "model": "$FINAL_MODEL",
      "mcp": ["batitong"],
      "secondary": true,
      "prompt_file": "/root/.opencode/agents/ai-security.md"
    },

    "headless-browser": {
      "model": "$FINAL_MODEL",
      "mcp": ["batitong"],
      "secondary": true,
      "prompt_file": "/root/.opencode/agents/headless-browser.md"
    },

    "kubernetes": {
      "model": "$FINAL_MODEL",
      "mcp": ["batitong"],
      "secondary": true,
      "prompt_file": "/root/.opencode/agents/kubernetes.md"
    },

    "nest": {
      "model": "$FINAL_MODEL",
      "mcp": ["batitong"],
      "secondary": true,
      "prompt_file": "/root/.opencode/agents/nest.md"
    },

    "php": {
      "model": "$FINAL_MODEL",
      "mcp": ["batitong"],
      "secondary": true,
      "prompt_file": "/root/.opencode/agents/php.md"
    },

    "ruby-on-rails": {
      "model": "$FINAL_MODEL",
      "mcp": ["batitong"],
      "secondary": true,
      "prompt_file": "/root/.opencode/agents/ruby.md"
    },

    "springboot": {
      "model": "$FINAL_MODEL",
      "mcp": ["batitong"],
      "secondary": true,
      "prompt_file": "/root/.opencode/agents/springboot.md"
    },

    "nodejs": {
      "model": "$FINAL_MODEL",
      "mcp": ["batitong"],
      "secondary": true,
      "prompt_file": "/root/.opencode/agents/nodejs-express-angular.md"
    },

    "wordpress": {
      "model": "$FINAL_MODEL",
      "mcp": ["batitong"],
      "secondary": true,
      "prompt_file": "/root/.opencode/agents/wordpress.md"
    },

    "prestashop": {
      "model": "$FINAL_MODEL",
      "mcp": ["batitong"],
      "secondary": true,
      "prompt_file": "/root/.opencode/agents/prestashop.md"
    },

    "moodle": {
      "model": "$FINAL_MODEL",
      "mcp": ["batitong"],
      "secondary": true,
      "prompt_file": "/root/.opencode/agents/moodle.md"
    },

    "magento": {
      "model": "$FINAL_MODEL",
      "mcp": ["batitong"],
      "secondary": true,
      "prompt_file": "/root/.opencode/agents/magento.md"
    },

    "joomla": {
      "model": "$FINAL_MODEL",
      "mcp": ["batitong"],
      "secondary": true,
      "prompt_file": "/root/.opencode/agents/joomla.md"
    },

    "drupal": {
      "model": "$FINAL_MODEL",
      "mcp": ["batitong"],
      "secondary": true,
      "prompt_file": "/root/.opencode/agents/drupal.md"
    },

    "infrastructure": {
      "model": "$FINAL_MODEL",
      "mcp": ["batitong"],
      "secondary": true,
      "prompt_file": "/root/.opencode/agents/infrastructure.md"
    },

    "bypass": {
      "model": "$FINAL_MODEL",
      "mcp": ["batitong"],
      "secondary": true,
      "prompt_file": "/root/.opencode/agents/bypass.md"
    },

    "takeover": {
      "model": "$FINAL_MODEL",
      "mcp": ["batitong"],
      "secondary": true,
      "prompt_file": "/root/.opencode/agents/takeover.md"
    },

    "credential-access": {
      "model": "$FINAL_MODEL",
      "mcp": ["batitong"],
      "secondary": true,
      "prompt_file": "/root/.opencode/agents/credential-access.md"
    },

    "lateral-movement": {
      "model": "$FINAL_MODEL",
      "mcp": ["batitong"],
      "secondary": true,
      "prompt_file": "/root/.opencode/agents/lateral-movement.md"
    },

    "exfiltration": {
      "model": "$FINAL_MODEL",
      "mcp": ["batitong"],
      "secondary": true,
      "prompt_file": "/root/.opencode/agents/exfiltration.md"
    },

    "verifier": {
      "model": "$FINAL_MODEL",
      "mcp": ["batitong"],
      "secondary": true,
      "prompt_file": "/root/.opencode/agents/verifier.md"
    },

    "tester": {
      "model": "$FINAL_MODEL",
      "mcp": ["batitong"],
      "secondary": true,
      "prompt_file": "/root/.opencode/agents/tester.md"
    },

    "planner": {
      "model": "$FINAL_MODEL",
      "mcp": ["batitong"],
      "secondary": true,
      "prompt_file": "/root/.opencode/agents/planner.md"
    },

    "curator": {
      "model": "$FINAL_MODEL",
      "mcp": ["batitong"],
      "secondary": true,
      "prompt_file": "/root/.opencode/agents/curator.md"
    },

    "aws": {
      "model": "$FINAL_MODEL",
      "mcp": ["batitong"],
      "secondary": true,
      "prompt_file": "/root/.opencode/agents/aws.md"
    },
    "azure": {
      "model": "$FINAL_MODEL",
      "mcp": ["batitong"],
      "secondary": true,
      "prompt_file": "/root/.opencode/agents/azure.md"
    },
    "gcp": {
      "model": "$FINAL_MODEL",
      "mcp": ["batitong"],
      "secondary": true,
      "prompt_file": "/root/.opencode/agents/gcp.md"
    },
    "entra-id": {
      "model": "$FINAL_MODEL",
      "mcp": ["batitong"],
      "secondary": true,
      "prompt_file": "/root/.opencode/agents/entra-id.md"
    },
    "github": {
      "model": "$FINAL_MODEL",
      "mcp": ["batitong"],
      "secondary": true,
      "prompt_file": "/root/.opencode/agents/github.md"
    },
    "gitlab": {
      "model": "$FINAL_MODEL",
      "mcp": ["batitong"],
      "secondary": true,
      "prompt_file": "/root/.opencode/agents/gitlab.md"
    },
    "jenkins": {
      "model": "$FINAL_MODEL",
      "mcp": ["batitong"],
      "secondary": true,
      "prompt_file": "/root/.opencode/agents/jenkins.md"
    },
    "terraform": {
      "model": "$FINAL_MODEL",
      "mcp": ["batitong"],
      "secondary": true,
      "prompt_file": "/root/.opencode/agents/terraform.md"
    },
    "ansible": {
      "model": "$FINAL_MODEL",
      "mcp": ["batitong"],
      "secondary": true,
      "prompt_file": "/root/.opencode/agents/ansible.md"
    },
    "docker": {
      "model": "$FINAL_MODEL",
      "mcp": ["batitong"],
      "secondary": true,
      "prompt_file": "/root/.opencode/agents/docker.md"
    },
    "container-registry": {
      "model": "$FINAL_MODEL",
      "mcp": ["batitong"],
      "secondary": true,
      "prompt_file": "/root/.opencode/agents/container-registry.md"
    },
    "container-platform": {
      "model": "$FINAL_MODEL",
      "mcp": ["batitong"],
      "secondary": true,
      "prompt_file": "/root/.opencode/agents/container-platform.md"
    },
    "hashicorp-vault": {
      "model": "$FINAL_MODEL",
      "mcp": ["batitong"],
      "secondary": true,
      "prompt_file": "/root/.opencode/agents/hashicorp-vault.md"
    },
    "sql-databases": {
      "model": "$FINAL_MODEL",
      "mcp": ["batitong"],
      "secondary": true,
      "prompt_file": "/root/.opencode/agents/sql-databases.md"
    },
    "nosql-databases": {
      "model": "$FINAL_MODEL",
      "mcp": ["batitong"],
      "secondary": true,
      "prompt_file": "/root/.opencode/agents/nosql-databases.md"
    },
    "messaging-cache": {
      "model": "$FINAL_MODEL",
      "mcp": ["batitong"],
      "secondary": true,
      "prompt_file": "/root/.opencode/agents/messaging-cache.md"
    },
    "firmware": {
      "model": "$FINAL_MODEL",
      "mcp": ["batitong"],
      "secondary": true,
      "prompt_file": "/root/.opencode/agents/firmware.md"
    },
    "golang": {
      "model": "$FINAL_MODEL",
      "mcp": ["batitong"],
      "secondary": true,
      "prompt_file": "/root/.opencode/agents/golang.md"
    },
    "sso-idp": {
      "model": "$FINAL_MODEL",
      "mcp": ["batitong"],
      "secondary": true,
      "prompt_file": "/root/.opencode/agents/sso-idp.md"
    },
    "gitops": {
      "model": "$FINAL_MODEL",
      "mcp": ["batitong"],
      "secondary": true,
      "prompt_file": "/root/.opencode/agents/gitops.md"
    },
    "observability": {
      "model": "$FINAL_MODEL",
      "mcp": ["batitong"],
      "secondary": true,
      "prompt_file": "/root/.opencode/agents/observability.md"
    },
    "storage": {
      "model": "$FINAL_MODEL",
      "mcp": ["batitong"],
      "secondary": true,
      "prompt_file": "/root/.opencode/agents/storage.md"
    },
    "edge-proxy": {
      "model": "$FINAL_MODEL",
      "mcp": ["batitong"],
      "secondary": true,
      "prompt_file": "/root/.opencode/agents/edge-proxy.md"
    },
    "vpn-remote-access": {
      "model": "$FINAL_MODEL",
      "mcp": ["batitong"],
      "secondary": true,
      "prompt_file": "/root/.opencode/agents/vpn-remote-access.md"
    },
    "firewall-network": {
      "model": "$FINAL_MODEL",
      "mcp": ["batitong"],
      "secondary": true,
      "prompt_file": "/root/.opencode/agents/firewall-network.md"
    },
    "email-infrastructure": {
      "model": "$FINAL_MODEL",
      "mcp": ["batitong"],
      "secondary": true,
      "prompt_file": "/root/.opencode/agents/email-infrastructure.md"
    },
    "backup": {
      "model": "$FINAL_MODEL",
      "mcp": ["batitong"],
      "secondary": true,
      "prompt_file": "/root/.opencode/agents/backup.md"
    },
    "pki-adcs": {
      "model": "$FINAL_MODEL",
      "mcp": ["batitong"],
      "secondary": true,
      "prompt_file": "/root/.opencode/agents/pki-adcs.md"
    },
    "mdm": {
      "model": "$FINAL_MODEL",
      "mcp": ["batitong"],
      "secondary": true,
      "prompt_file": "/root/.opencode/agents/mdm.md"
    },
    "business-platforms": {
      "model": "$FINAL_MODEL",
      "mcp": ["batitong"],
      "secondary": true,
      "prompt_file": "/root/.opencode/agents/business-platforms.md"
    },
    "hypervisor": {
      "model": "$FINAL_MODEL",
      "mcp": ["batitong"],
      "secondary": true,
      "prompt_file": "/root/.opencode/agents/hypervisor.md"
    }
  }
}
EOF

echo "OpenCode config written to $OPENCODE_CONFIG_FILE"

#######################################
# Role-based model rotation (Phase-1). Assign the REASONING-tier model to reasoning-
# role agents (orchestrators / planner / verifier / oracle / curator) and the EXECUTION-
# tier model to every other specialist. GATED + VALIDATED inside
# live_push.resolve_role_models: OFF by default (both tiers = $FINAL_MODEL => the config
# is left byte-identical, ZERO regression); ON only when OPENCODE_REASONING_MODEL /
# OPENCODE_EXECUTION_MODEL / OPENCODE_ROLE_ROTATION are set. Crash-safe: `|| true` +
# internal try/except leave the uniform config on ANY error (never crash-loops boot).
#######################################
if command -v python3 >/dev/null 2>&1; then
  OC_ROSTER="${_ROSTER:-}" FINAL_MODEL="$FINAL_MODEL" \
  python3 - "$OPENCODE_CONFIG_FILE" <<'PYEOF' 2>/dev/null || true
import json, os, sys
cfg_path = sys.argv[1]
try:
    sys.path.insert(0, "/opt/batitong/mcp/server")
    from api import live_push
    roster = [m for m in os.environ.get("OC_ROSTER", "").split() if m.strip()]
    default = os.environ.get("FINAL_MODEL", "").strip()
    res = live_push.resolve_role_models(roster, default=default)
    if not res.get("enabled"):
        sys.exit(0)  # rotation OFF -> leave the uniform config untouched
    reasoning = (res.get("reasoning") or default).strip()
    execution = (res.get("execution") or default).strip()
    reasoning_roles = set(live_push.REASONING_ROLE_AGENTS)
    cfg = json.load(open(cfg_path, encoding="utf-8"))
    agents = cfg.get("agent") or {}
    for name, a in agents.items():
        if isinstance(a, dict):
            a["model"] = reasoning if name in reasoning_roles else execution
    tmp = cfg_path + ".roletmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(cfg, fh, indent=2)
    os.replace(tmp, cfg_path)
    sys.stderr.write(f"[role-rotation] reasoning={reasoning} execution={execution}\n")
except SystemExit:
    raise
except Exception:
    pass  # leave the uniform config; role rotation is best-effort
PYEOF
  log "Role-based model rotation pass complete (gated; OFF unless env-configured)."
fi

#######################################
# OpenCode v1.18.35 agent modes, title suppression, E3 tool-free oracle,
# per-agent steps + tool_output thresholds
#######################################
if command -v python3 >/dev/null 2>&1; then
  python3 - "$OPENCODE_CONFIG_FILE" <<'PYEOF'
import json, os, sys
cfg_path = sys.argv[1]
try:
    cfg = json.load(open(cfg_path, encoding="utf-8"))
except Exception as e:
    print("[depth] steps/tool_output injection skipped:", e); sys.exit(0)

agents = cfg.get("agent")
if isinstance(agents, dict):
    clean_agents = {
        "title": {"disable": True},
    }
    for name, a in agents.items():
        if not isinstance(a, dict) or name == "title":
            continue
        is_primary = bool(a.get("primary")) or a.get("mode") == "primary"
        raw_pf = str(a.get("prompt_file") or "")
        if not raw_pf and str(a.get("prompt") or "").startswith("{file:"):
            raw_pf = str(a["prompt"])[len("{file:"):-1]
        fname = os.path.basename(raw_pf) if raw_pf else f"{name}.md"
        entry = {
            "model": a.get("model"),
            "mode": "primary" if is_primary else "subagent",
            "prompt": "{file:/root/.opencode/agents/" + fname + "}",
            "steps": 4 if name == "oracle" else int(a.get("steps") or (800 if is_primary else 250)),
        }
        if name == "oracle":
            entry["permission"] = {"*": "deny"}
            entry["tools"] = {
                "*": False,
                "batitong_*": False,
                "bash": False,
                "edit": False,
                "write": False,
                "patch": False,
                "read": False,
                "glob": False,
                "grep": False,
                "list": False,
                "webfetch": False,
                "websearch": False,
                "task": False,
                "todowrite": False,
                "skill": False,
                "question": False,
            }
        elif isinstance(cfg.get("permission"), dict):
            # OpenCode v1.18.35's per-agent `.md` frontmatter loader RESETS
            # permission for an agent unless it is pinned explicitly here in
            # cfg["agent"][name]["permission"] -- the top-level global
            # `permission` block alone is NOT enough. Without this, a
            # fallback/retry model (observed live: flint-40b-free,
            # iceman-free) can call the built-in `bash`/`edit`/`write` tools
            # directly instead of the MCP `batitong_*` tools. Deep-copy the
            # same deny-list + scoped `read` allowlist already enforced
            # globally so every agent is bound identically.
            entry["permission"] = json.loads(json.dumps(cfg["permission"]))
        clean_agents[name] = entry
    cfg["agent"] = clean_agents

to = cfg.setdefault("tool_output", {})
to["max_lines"] = 4000
to["max_bytes"] = 131072
cfg.pop("compaction", None)
json.dump(cfg, open(cfg_path, "w", encoding="utf-8"), indent=2)
print("[depth] OpenCode v1.18.35 agent modes, title disabled, tool-free oracle, steps + tool_output applied")
PYEOF
fi

#######################################
# Merge operator-defined MCP integrations (e.g. Burp Suite MCP Server) written
# by the dashboard Settings → MCP Integrations panel.
#######################################
MCP_INTEGRATIONS_FILE="$OPENCODE_CONFIG_DIR/mcp-integrations.json"
if [ -f "$MCP_INTEGRATIONS_FILE" ] && command -v python3 >/dev/null 2>&1; then
  python3 - "$OPENCODE_CONFIG_FILE" "$MCP_INTEGRATIONS_FILE" <<'PYEOF'
import json, re, sys
cfg_path, intg_path = sys.argv[1], sys.argv[2]
try:
    cfg = json.load(open(cfg_path, encoding="utf-8"))
    intg = json.load(open(intg_path, encoding="utf-8"))
except Exception as e:
    print("[mcp] integrations merge skipped:", e); sys.exit(0)
servers = intg.get("servers")
if not isinstance(servers, list):
    b = intg.get("burp")
    servers = [dict(b, id="burp", transport="remote")] if isinstance(b, dict) else []
ID = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")
mcp = cfg.setdefault("mcp", {})
added = []
for s in servers:
    if not isinstance(s, dict) or not s.get("enabled"):
        continue
    sid = str(s.get("id") or "").strip().lower()
    if not ID.match(sid) or sid == "batitong":
        continue
    transport = s.get("transport") or ("local" if s.get("command") else "remote")
    if transport == "local":
        cmd = s.get("command") or ""
        parts = cmd if isinstance(cmd, list) else cmd.split()
        if not parts:
            continue
        mcp[sid] = {"type": "local", "command": parts, "enabled": True}
    else:
        url = (s.get("url") or "").strip()
        if not url:
            continue
        mcp[sid] = {"type": "remote", "url": url, "enabled": True}
    added.append(sid)
if added:
    for a in (cfg.get("agent") or {}).values():
        if isinstance(a, dict) and isinstance(a.get("mcp"), list) and a["mcp"]:
            for sid in added:
                if sid not in a["mcp"]:
                    a["mcp"].append(sid)
    json.dump(cfg, open(cfg_path, "w", encoding="utf-8"), indent=2)
    print("[mcp] merged MCP servers:", ", ".join(added))
else:
    print("[mcp] no enabled MCP integrations to merge")
PYEOF
fi

# The generated config can contain provider API keys (merged from
# model-providers.json). Keep it owner-only; it is bind-mounted into the
# container and never needs to be world-readable.
chmod 600 "$OPENCODE_CONFIG_FILE" 2>/dev/null || true

if [ -f /root/conf/egress-forwarder.py ] && command -v python3 >/dev/null 2>&1; then
  python3 /root/conf/egress-forwarder.py --daemon 2>/dev/null || true
fi

#######################################
# Zen Gateway Session-Rotation Forwarder (loopback-only): fixes the
# opencode.ai gateway's step=1 "FreeUsageLimitError" burst-quota 429 +
# the stray `id`-field HTTP 400 described in zen-gateway-forwarder.js.
# Idempotent (self-detects an already-live instance via PID file + health
# probe) so re-running apply-settings.sh on every `docker restart` is safe.
#######################################
if [ -f /root/conf/zen-gateway-forwarder.js ] && command -v /usr/local/bin/opencode >/dev/null 2>&1; then
  BUN_BE_BUN=1 nohup /usr/local/bin/opencode /root/conf/zen-gateway-forwarder.js \
    >>/var/log/zen-gateway-forwarder.log 2>&1 &
  disown || true
  log "Zen Gateway Forwarder launch requested (loopback :${BATITONG_ZEN_FORWARDER_PORT:-18885})"
fi

if command -v /usr/local/bin/opencode >/dev/null 2>&1; then
  log "OpenCode binary verified: $(/usr/local/bin/opencode --version 2>/dev/null || echo unknown)"
fi
