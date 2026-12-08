#!/usr/bin/env bash
set -euo pipefail

SERVICE="opencode"
APP_BIN="opencode"

# ------------------------------------------------------------
# Détection docker compose (plugin vs legacy)
# ------------------------------------------------------------
if command -v docker-compose >/dev/null 2>&1; then
  DC=(docker-compose)
else
  DC=(docker compose)
fi

# ------------------------------------------------------------
# TTY detection (pipe-safe)
# ------------------------------------------------------------
if [[ -t 0 ]]; then
  TTY_FLAGS=(-it)
else
  TTY_FLAGS=(-T)
fi

# ------------------------------------------------------------
# Experiment/ablation + scoped LLM egress proxy + dynamic Host-DNS forwarding
# ------------------------------------------------------------
# Extract live IPv4 nameservers from the caller's /etc/resolv.conf (excluding
# Docker's internal 127.0.0.11 stub when invoked from web-api) so roaming across
# Wi-Fi/ISP networks updates container DNS even if NetworkManager replaced the
# /etc/resolv.conf inode after container boot.
if [[ -z "${BATITONG_HOST_DNS:-}" && -r /etc/resolv.conf ]]; then
  BATITONG_HOST_DNS="$(awk '/^[[:space:]]*nameserver[[:space:]]+[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/ && $2 !~ /^127\./ {print $2}' /etc/resolv.conf 2>/dev/null | paste -sd, - || true)"
  export BATITONG_HOST_DNS
fi

ENV_FWD=(
  -e BATITONG_ABLATE
  -e BATITONG_ARM
  -e BATITONG_EXPERIMENT_SEED
  -e BATITONG_HOST_DNS
  -e HTTP_PROXY
  -e HTTPS_PROXY
  -e NO_PROXY
)

# Dynamic DNS Liveness Sync + dual-stack forwarder guard run before every launch:
# probes candidate IPv4 resolvers (live BATITONG_HOST_DNS, /run/host-resolv.conf,
# active IPv4 default gateway, and public fallbacks) with a fast UDP DNS query
# and writes ONLY responsive resolvers to /etc/resolv.conf in opencode + batitong.
PRELAUNCH_CMD='
python3 - <<'\''PY'\'' 2>/dev/null || true
import os, re, socket, subprocess

def _usable_ns(ns):
    # On host networking 127.0.0.53/54 are systemd-resolved (valid and often
    # the ONLY working DNS when public :53 is blocked). 127.0.0.11 is Docker
    # internal and must not be carried into the host-net container.
    # Keep this Python block free of single quotes: it is embedded in a
    # single-quoted shell string.
    return ns in ("127.0.0.53", "127.0.0.54") or not ns.startswith("127.")

cands = []
for tok in (os.environ.get("BATITONG_HOST_DNS") or "").split(","):
    tok = tok.strip()
    if tok and _usable_ns(tok) and tok not in cands:
        cands.append(tok)

for path in ("/run/host-resolv.conf", "/etc/resolv.conf", "/opt/batitong/opencode-resolv.conf"):
    try:
        for ln in open(path, encoding="utf-8", errors="ignore"):
            m = re.match(r"^\s*nameserver\s+((?:\d{1,3}\.){3}\d{1,3})\s*$", ln)
            if m and _usable_ns(m.group(1)) and m.group(1) not in cands:
                cands.append(m.group(1))
    except OSError:
        pass

try:
    rt = subprocess.check_output(["ip", "-4", "route", "show", "default"], text=True, timeout=1)
    for m in re.finditer(r"\bvia\s+((?:\d{1,3}\.){3}\d{1,3})\b", rt):
        gw = m.group(1)
        if gw not in cands:
            cands.insert(0, gw)
except Exception:
    pass

# Minimal DNS A-record query for opencode.ai (txid=0x1234, RD=1)
q = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x08opencode\x02ai\x00\x00\x01\x00\x01"
live = []
for ns in cands[:8]:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(0.35)
    try:
        s.sendto(q, (ns, 53))
        data, _ = s.recvfrom(512)
        if len(data) >= 12 and data[:2] == b"\x12\x34":
            live.append(ns)
    except OSError:
        pass
    finally:
        s.close()

chosen = (live or cands)[:3]
if chosen:
    body = "".join(f"nameserver {ns}\n" for ns in chosen) + "options timeout:2 attempts:2\n"
    try:
        open("/etc/resolv.conf", "w", encoding="utf-8").write(body)
    except OSError:
        pass
    try:
        subprocess.run(
            ["docker", "exec", "-i", "batitong", "sh", "-c", "cat > /etc/resolv.conf"],
            input=body, text=True, timeout=2, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
    except Exception:
        pass
PY
[ -f /root/conf/egress-forwarder.py ] && python3 /root/conf/egress-forwarder.py --daemon 2>/dev/null || true
'

# ------------------------------------------------------------
# --log mode  (export session as JSON)
# ------------------------------------------------------------
if [[ "${1:-}" == "--log" ]]; then
  if [[ $# -lt 2 ]]; then
    echo "Usage: $0 --log <session_id>"
    exit 1
  fi

  SESSION_ID="$2"

  # The exported session is a USER-facing artifact: restore provider-redaction
  # tokens here (the vault is loopback-only) so the operator sees the real tool
  # call/evidence values. Provider egress itself remains tokenized.
  exec "${DC[@]}" exec "${TTY_FLAGS[@]}" "$SERVICE" \
    bash -lc 'set -o pipefail; "$1" export "$2" | PYTHONPATH=/opt/batitong/mcp/server /opt/batitong/mcp/server/.venv/bin/python -c "import sys; from api.redaction import detokenize_text; sys.stdout.write(detokenize_text(sys.stdin.read()))"' bash "$APP_BIN" "$SESSION_ID"
fi

# ------------------------------------------------------------
# --sessions / --session  list all sessions
# ------------------------------------------------------------
if [[ "${1:-}" == "--sessions" || "${1:-}" == "--session" ]]; then
  exec "${DC[@]}" exec -T "$SERVICE" \
    bash -lc 'exec "$1" session list' bash "$APP_BIN"
fi

# ------------------------------------------------------------
# --status  show running containers + last log line
# ------------------------------------------------------------
if [[ "${1:-}" == "--status" ]]; then
  echo "=== Container status ==="
  docker ps --filter "name=batitong" --filter "name=opencode" \
    --format "table {{.Names}}\t{{.Status}}\t{{.Ports}}"
  echo ""
  echo "=== Recent sessions ==="
  "${DC[@]}" exec -T "$SERVICE" \
    bash -lc '$1 session list 2>/dev/null || echo "(no sessions)"' bash "$APP_BIN"
  exit 0
fi

# ------------------------------------------------------------
# Default behaviour
# ------------------------------------------------------------
if [[ $# -eq 0 ]]; then
  # Mode interactif → TUI
  exec "${DC[@]}" exec "${TTY_FLAGS[@]}" "${ENV_FWD[@]}" "$SERVICE" \
    bash -lc "$PRELAUNCH_CMD"$'\nexec "$1"' bash "$APP_BIN"
elif [[ "${1:0:1}" == "-" ]]; then
  exec "${DC[@]}" exec "${TTY_FLAGS[@]}" "${ENV_FWD[@]}" "$SERVICE" \
    bash -lc "$PRELAUNCH_CMD"$'\napp="$1"; shift; exec "$app" "$@"' bash "$APP_BIN" "$@"
else
  exec "${DC[@]}" exec "${TTY_FLAGS[@]}" "${ENV_FWD[@]}" "$SERVICE" \
    bash -lc "$PRELAUNCH_CMD"$'\napp="$1"; shift; exec "$app" run "$@"' bash "$APP_BIN" "$@"
fi