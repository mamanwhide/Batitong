#!/usr/bin/env bash
# Plane A readiness check — read-only except an optional --canary trigger.
#
# Usage (host user must be in the docker group; on this machine use sg):
#   sg docker -c './scripts/validate-plane-a.sh'
#   sg docker -c './scripts/validate-plane-a.sh --canary'
#
# It checks:
#   1) containers healthy
#   2) opencode has NO global HTTP(S)_PROXY (provider isolation)
#   3) zen broker health + GET /models
#   4) proxy_settings v2 / policy / canary state via the dashboard API
#   5) optional: request an active L2/L3 canary and poll for completion
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

BASE="${BATITONG_API_BASE:-http://127.0.0.1:8080}"
CANARY=0
[[ "${1:-}" == "--canary" ]] && CANARY=1

say() { printf '\n== %s ==\n' "$*"; }
fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }

PASS="$(grep -E '^DASHBOARD_PASSWORD=' .env 2>/dev/null | tail -1 | cut -d= -f2- || true)"
CURL_AUTH=()
if [[ -n "${PASS}" ]]; then
  TOKEN="$(curl -s -m 10 -X POST "${BASE}/api/v1/auth/login" \
    -H 'Content-Type: application/json' \
    -d "{\"password\":\"${PASS}\"}" \
    | python3 -c 'import json,sys; print(json.load(sys.stdin).get("token",""))' 2>/dev/null || true)"
  [[ -n "${TOKEN}" ]] && CURL_AUTH=(-H "Authorization: Bearer ${TOKEN}")
fi

say "containers"
docker ps --format '{{.Names}} {{.Status}}' | grep -E '^(batitong|opencode|batitong-web-api|batitong-web-ui) ' || fail "expected containers not running"
for c in opencode batitong-web-api batitong-web-ui; do
  state="$(docker inspect -f '{{.State.Health.Status}}' "$c" 2>/dev/null || echo unknown)"
  [[ "$state" == "healthy" ]] || fail "$c health=$state"
done

say "DNS / resolver"
for c in opencode batitong; do
  if ! docker exec "$c" sh -c 'timeout 5 getent ahostsv4 opencode.ai >/dev/null 2>&1'; then
    fail "$c cannot resolve opencode.ai (check /etc/resolv.conf: host 127.0.0.53/54, not public-only)"
  fi
  echo "OK: $c resolves opencode.ai"
done
if ! docker exec opencode sh -c 'grep -q "127.0.0.53" /etc/resolv.conf'; then
  echo "WARN: opencode /etc/resolv.conf has no 127.0.0.53 host stub; public DNS may be blocked"
fi

say "provider isolation (opencode proxy env)"
if docker exec opencode sh -c 'env | grep -iE "^(http|https|all)_proxy="' >/dev/null 2>&1; then
  fail "global proxy env detected in opencode; non-Zen providers would be proxied"
fi
echo "OK: no global HTTP(S)_PROXY in opencode"

say "zen broker"
health="$(docker exec opencode curl -s -m 5 http://127.0.0.1:18885/__zen_forwarder_health || true)"
[[ "$health" == "ok" ]] || fail "broker health=$health"
echo "OK: broker health"
code="$(docker exec opencode curl -s -m 45 -o /dev/null -w '%{http_code}' http://127.0.0.1:18885/models || true)"
[[ "$code" == "200" ]] || fail "broker GET /models -> $code"
echo "OK: broker GET /models -> 200"

say "proxy settings snapshot"
SNAP="$(curl -s -m 10 "${CURL_AUTH[@]}" "${BASE}/api/v1/settings/proxies")"
printf '%s' "$SNAP" | python3 -c '
import json,sys
d=json.load(sys.stdin)
print("version:", d.get("version"), "schema:", d.get("schema"))
print("mode:", d.get("mode"), "direct_healthy:", d.get("direct_healthy"),
      "account_cooldown_s:", d.get("account_cooldown_remaining_s"))
print("verified:", d.get("verified_count"), "healthy:", d.get("healthy_proxy_count"),
      "canary_checked:", d.get("canary_checked_count"), "canary_pass:", d.get("canary_healthy_count"))
p=d.get("policy") or {}
print("policy: sticky_effective=%s (%s), require_canary=%s (%s), schemes=%s" % (
      p.get("sticky_effective"), p.get("sticky_source"),
      p.get("require_canary_effective"), p.get("require_canary_source"),
      p.get("allowed_schemes")))
st={}
for x in d.get("proxies", []):
    st[x.get("canary_status") or "unchecked"] = st.get(x.get("canary_status") or "unchecked", 0)+1
print("canary_status:", st)
if (d.get("healthy_proxy_count") or 0) == 0:
    print("WARN: no routable proxy; campaigns will use DIRECT until quota/proxy recovers")
if (d.get("canary_healthy_count") or 0) == 0 and (d.get("verified_count") or 0) > 0:
    print("WARN: no proxy has passed the L2 canary; strict mode would use DIRECT only")
'

if [[ "$CANARY" == "1" ]]; then
  say "request active canary (L2 POST+SSE / L3)"
  curl -s -m 10 "${CURL_AUTH[@]}" -X POST "${BASE}/api/v1/settings/proxies/canary" >/dev/null
  for _ in $(seq 1 24); do
    sleep 5
    SNAP="$(curl -s -m 10 "${CURL_AUTH[@]}" "${BASE}/api/v1/settings/proxies")"
    trig="$(printf '%s' "$SNAP" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("canary_last_trigger") or "")')"
    cyc="$(printf '%s' "$SNAP" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("canary_last_cycle_at") or "")')"
    if [[ "$trig" == "manual" && -n "$cyc" ]]; then
      printf '%s' "$SNAP" | python3 -c '
import json,sys,collections
d=json.load(sys.stdin)
st=collections.Counter((p.get("canary_status") or "unchecked") for p in d.get("proxies",[]))
print("canary done:", d.get("canary_last_cycle_at"), "checked:", d.get("canary_checked_count"),
      "pass:", d.get("canary_healthy_count"), "status:", dict(st))
'
      break
    fi
    echo "waiting for canary…"
  done
fi

cat <<'EOF'

Next (live campaign test flow):
  1. Settings -> LLM Egress Proxy Chain: add a working dedicated/custom proxy and Save.
  2. Refresh Pool (L1: CONNECT + TLS + Zen models) -> wait until it appears in the list.
  3. Test Canary (L2 POST+SSE; L3 sustained) -> wait for CANARY OK / score.
  4. Optional: enable "Require active canary" for strict admission.
  5. Launch a campaign, then watch Campaign Detail live terminal + this panel.
  6. If direct POST is quota-limited, add a dedicated proxy or wait for the reset window.
EOF
