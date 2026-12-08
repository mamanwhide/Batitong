#!/usr/bin/env bash
# Validate the raw-dashboard / redacted-provider plumbing.
# Read-only; safe to run while a campaign is live.
#
# Usage:
#   sg docker -c './scripts/validate-redaction.sh'
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

docker info >/dev/null 2>&1 || {
  echo "ERROR: docker permission denied. Run via: sg docker -c '$0'" >&2
  exit 1
}

echo "== provider/redaction endpoints =="
GW="$(docker exec opencode curl -s -m 3 http://127.0.0.1:18888/__health 2>/dev/null || true)"
echo "$GW"
echo "$GW" | grep -q '"ok":true' || { echo "ERROR: redaction gateway unhealthy" >&2; exit 1; }
ZEN="$(docker exec opencode curl -s -m 3 http://127.0.0.1:18885/__zen_forwarder_health 2>/dev/null || true)"
[[ "$ZEN" == "ok" ]] || { echo "ERROR: zen broker health=$ZEN" >&2; exit 1; }
echo "zen broker: ok"

echo "== provider baseURLs (no secrets) =="
docker exec -i opencode python3 - <<'PY'
import json
cfg=json.load(open("/root/.config/opencode/opencode.json"))
for pid, p in (cfg.get("provider") or {}).items():
    print(f"{pid}: {((p.get('options') or {}).get('baseURL') or '')}")
PY

echo "== redactor / detokenizer self-test =="
docker exec -i opencode bash -s <<'EOS'
set -e
T=/tmp/btng-redaction-selftest
rm -rf "$T"; mkdir -p "$T/vault"
cat > "$T/test.js" <<'JS'
import fs from "fs";
import { redactJsonRequest } from "/root/conf/redactor.js";
const body={model:"test",messages:[
 {role:"user",content:"password: Secret123! email alice@example.com"},
 {role:"tool",content:'passwordHash: "789f2cd38a179ab619679cc58585e372cf35fec5f4220578c3e5c392e1374ef4"'},
 {role:"assistant",tool_calls:[{id:"c1",type:"function",function:{name:"execute_command",arguments:JSON.stringify({command:"curl -H 'Authorization: Bearer abcdefghijk' https://x",password:"P@ssw0rd!"})}}]}
]};
const r=redactJsonRequest(JSON.stringify(body));
fs.writeFileSync(process.env.T + "/redacted.json", r.text);
const leaks=["Secret123!","alice@example.com","P@ssw0rd!","abcdefghijk","789f2cd38a179ab619679cc58585e372cf35fec5f4220578c3e5c392e1374ef4"];
if (leaks.some(x=>r.text.includes(x))) { console.error("RAW LEAK"); process.exit(2); }
if (r.count < 5) { console.error("too few redactions: "+r.count); process.exit(3); }
console.log("redactions="+r.count+" no_raw_leak=true");
JS
T=$T BATITONG_REDACTION_VAULT=$T/vault BUN_BE_BUN=1 /usr/local/bin/opencode "$T/test.js"
cd /opt/batitong/mcp/server
T=$T BATITONG_REDACTION_VAULT=$T/vault ./.venv/bin/python - <<'PY'
import json, os, sys
sys.path.insert(0, "/opt/batitong/mcp/server")
from api.redaction import detokenize_obj
d=json.load(open(os.environ["T"]+"/redacted.json"))
s=json.dumps(detokenize_obj(d))
for x in ("Secret123!","alice@example.com","P@ssw0rd!","abcdefghijk","789f2cd38a179ab619679cc58585e372cf35fec5f4220578c3e5c392e1374ef4"):
    assert x in s, x
print("detokenize_ok=true")
PY
rm -rf "$T"
EOS

echo "== vault / raw storage permissions =="
docker exec opencode sh -c '
  stat -c "%a %n" /opt/batitong/mcp/server/data/llm_redaction_vault 2>/dev/null || true
  stat -c "%a %n" /opt/batitong/mcp/server/data/llm_egress_providers.json 2>/dev/null || true
  stat -c "%a %n" /opt/batitong/mcp/server/data/vulnerabilities 2>/dev/null || true
  stat -c "%a %n" /opt/batitong/mcp/server/data/reports 2>/dev/null || true
'

echo "REDACTION_PIPELINE_OK"
