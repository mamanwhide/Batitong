#!/usr/bin/env bash
# Apply the raw-dashboard / redacted-provider update to the running stack.
#
# SAFETY: refuses to recreate `opencode` (and restart the control plane) while
# an `opencode run` campaign is active. Wait for the campaign to finish, or use
# --force only if you accept interrupting it.
#
# Usage (docker group):
#   sg docker -c './scripts/apply-redaction-update.sh'
#   sg docker -c './scripts/apply-redaction-update.sh --force'
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

FORCE=0
[[ "${1:-}" == "--force" ]] && FORCE=1

if ! docker info >/dev/null 2>&1; then
  echo "ERROR: docker permission denied. Run via: sg docker -c '$0'" >&2
  exit 1
fi

ACTIVE="$(docker exec opencode sh -c 'ps -eo args | grep -E "opencode run" | grep -v grep || true' 2>/dev/null || true)"
if [[ -n "$ACTIVE" && "$FORCE" != "1" ]]; then
  echo "Refusing to apply: an opencode campaign is currently running." >&2
  echo "$ACTIVE" >&2
  echo "Wait for it to finish, then re-run this script." >&2
  exit 2
fi

for f in conf/redactor.js conf/llm-egress-gateway.js; do
  [[ -f "$f" ]] || { echo "ERROR: missing $f" >&2; exit 1; }
done

echo "== recreating opencode (new redactor/gateway mounts, apply-settings at boot) =="
docker compose up -d opencode

echo "== waiting for opencode health =="
for _ in $(seq 1 60); do
  state="$(docker inspect -f '{{.State.Health.Status}}' opencode 2>/dev/null || echo unknown)"
  [[ "$state" == "healthy" ]] && break
  sleep 2
done
state="$(docker inspect -f '{{.State.Health.Status}}' opencode 2>/dev/null || echo unknown)"
[[ "$state" == "healthy" ]] || { echo "ERROR: opencode health=$state" >&2; docker logs --tail 80 opencode >&2; exit 1; }

echo "== restarting web-api (raw storage/loot code) =="
docker restart batitong-web-api >/dev/null
for _ in $(seq 1 30); do
  state="$(docker inspect -f '{{.State.Health.Status}}' batitong-web-api 2>/dev/null || echo unknown)"
  [[ "$state" == "healthy" ]] && break
  sleep 2
done
[[ "$state" == "healthy" ]] || { echo "ERROR: web-api health=$state" >&2; exit 1; }

echo "== loopback redaction gateway =="
GW="$(docker exec opencode curl -s -m 3 http://127.0.0.1:18888/__health 2>/dev/null || true)"
echo "$GW"
echo "$GW" | grep -q '"ok":true' || { echo "ERROR: redaction gateway unhealthy" >&2; exit 1; }

echo "== zen broker =="
ZEN="$(docker exec opencode curl -s -m 3 http://127.0.0.1:18885/__zen_forwarder_health 2>/dev/null || true)"
[[ "$ZEN" == "ok" ]] || { echo "ERROR: zen broker health=$ZEN" >&2; exit 1; }
echo "ok"

echo "== provider baseURLs (no secrets printed) =="
docker exec -i opencode python3 - <<'PY'
import json
cfg=json.load(open("/root/.config/opencode/opencode.json"))
for pid, p in (cfg.get("provider") or {}).items():
    base=((p.get("options") or {}).get("baseURL") or "")
    print(f"{pid}: {base}")
PY

echo "== vault/config permissions =="
docker exec opencode sh -c '
  stat -c "%a %n" /opt/batitong/mcp/server/data/llm_redaction_vault 2>/dev/null || true
  stat -c "%a %n" /opt/batitong/mcp/server/data/llm_egress_providers.json 2>/dev/null || true
'

echo "== plane A readiness =="
sg docker -c "./scripts/validate-plane-a.sh" || true

cat <<'EOF'

Applied. New campaigns now:
  - write RAW evidence to the dashboard/storage;
  - send only __BTNG_SEC_...__ tokens to the provider;
  - detokenize those tokens at the MCP tool boundary.

Start a NEW campaign to exercise this path. Existing campaigns keep the code
they started with until they finish.
EOF
