#!/usr/bin/env bash
set -euo pipefail

COMPOSE_FILE="docker-compose-dev.yml"
OPENCODE_ENV_FILE=".opencode.env"

RUNTIME_CLEAN_PATHS=(
  "./batitong-settings/opencode.json"
  "./batitong-settings/opencode.jsonc"
  "./batitong-settings/auth.json"
  "./batitong-settings/log"
  "./batitong-settings/storage"
  "./batitong-settings/tool-output"
)

# Colors
CYAN="\033[1;36m"
BLUE="\033[1;34m"
GREEN="\033[1;32m"
YELLOW="\033[1;33m"
RED="\033[1;31m"
MAGENTA="\033[1;35m"
BOLD="\033[1m"
RESET="\033[0m"

# ─────────────────────────────────────────────────────────────────
# Parse args
# ─────────────────────────────────────────────────────────────────
FORCE_RESET=false
FULL_PURGE=false
for ARG in "$@"; do
  case "${ARG}" in
    --help|-h)
      echo "Usage: ./install-dev.sh [OPTIONS]"
      echo ""
      echo "Options:"
      echo "  --init    Reconfigure LLM runtime mode (OpenCode default vs Local LLM/Ollama)"
      echo "  --purge   Full Docker image/cache purge before rebuilding"
      echo "  --help    Show this help"
      echo ""
      echo "Note: Additional API-key providers can be added directly from the Web UI Launch Form."
      exit 0 ;;
    --reset|--init) FORCE_RESET=true ;;
    --purge) FULL_PURGE=true ;;
  esac
done

SCRIPT_DIR="$(pwd)"

echo -e "${CYAN}"
cat << "EOF"

 ____        _   _ _                    
| __ )  __ _| |_(_) |_ ___  _ __   __ _ 
|  _ \ / _` | __| | __/ _ \| '_ \ / _` |
| |_) | (_| | |_| | || (_) | | | | (_| |
|____/ \__,_|\__|_|\__\___/|_| |_|\__, |
                                  |___/ 

EOF
echo -e "${RESET}"

echo -e "${BLUE}Checking prerequisites...${RESET}"

# Check Docker binary
if ! command -v docker >/dev/null 2>&1; then
  echo -e "${RED}Docker is not installed.${RESET}"
  echo -e "${YELLOW}Install Docker before running this script:${RESET}"
  echo "https://docs.docker.com/engine/install/"
  exit 1
fi

# Check Docker daemon
if ! docker info >/dev/null 2>&1; then
  echo -e "${RED}Docker daemon is not running.${RESET}"
  echo -e "${YELLOW}Start Docker and retry.${RESET}"
  exit 1
fi

# Check Docker Compose v2
if ! docker compose version >/dev/null 2>&1; then
  echo -e "${RED}Docker Compose v2 is not available.${RESET}"
  echo -e "${YELLOW}Install Docker Compose plugin:${RESET}"
  echo "https://docs.docker.com/compose/install/"
  exit 1
fi

echo -e "${GREEN}Docker and Docker Compose detected${RESET}"

# ─────────────────────────────────────────────────────────────────
# Dynamic Docker Daemon DNS Guard (prevents stale static DNS in /etc/docker/daemon.json
# from breaking `docker compose build` when roaming across Wi-Fi/ISP networks)
# ─────────────────────────────────────────────────────────────────
if [ -r /etc/docker/daemon.json ] && grep -q '"dns"' /etc/docker/daemon.json 2>/dev/null; then
  STALE_DNS="$(python3 - <<'PY' 2>/dev/null || true
import json, socket
try:
    cfg = json.load(open("/etc/docker/daemon.json", encoding="utf-8"))
    dns = cfg.get("dns") or []
except Exception:
    dns = []
if dns:
    ns = str(dns[0]).strip()
    q = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x06debian\x03org\x00\x00\x01\x00\x01"
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(1.0)
    try:
        s.sendto(q, (ns, 53))
        s.recvfrom(512)
    except OSError:
        print(ns)
    finally:
        s.close()
PY
)"
  if [ -n "$STALE_DNS" ]; then
    echo -e "${YELLOW}  Warning: /etc/docker/daemon.json contains unreachable static DNS (${STALE_DNS}).${RESET}"
    echo -e "${YELLOW}  Removing static 'dns' override so Docker dynamically uses host NetworkManager DNS...${RESET}"
    if sudo python3 -c '
import json, shutil
shutil.copy2("/etc/docker/daemon.json", "/etc/docker/daemon.json.bak")
cfg = json.load(open("/etc/docker/daemon.json"))
cfg.pop("dns", None)
json.dump(cfg, open("/etc/docker/daemon.json", "w"), indent=2)
' 2>/dev/null && sudo systemctl restart docker 2>/dev/null; then
      echo -e "${GREEN}  Docker daemon DNS switched to dynamic host resolution.${RESET}"
    else
      echo -e "${YELLOW}  Could not auto-update /etc/docker/daemon.json — remove \"dns\" from /etc/docker/daemon.json and restart docker if apt-get fails during build.${RESET}"
    fi
  fi
fi

# ─────────────────────────────────────────────────────────────────
# Ollama helpers
# ─────────────────────────────────────────────────────────────────

# Return true if Ollama API is reachable on localhost
_ollama_running() {
  curl -sf --max-time 3 http://localhost:11434/api/tags >/dev/null 2>&1
}

# Ensure OLLAMA_HOST=0.0.0.0 is set in the systemd unit (requires sudo).
# Silent no-op when systemd is not available.
_ensure_ollama_host_env() {
  local svc="/etc/systemd/system/ollama.service"
  [ -f "$svc" ] || return 0
  grep -q 'OLLAMA_HOST' "$svc" && return 0
  echo -e "${YELLOW}  Setting OLLAMA_HOST=0.0.0.0 in ollama.service (requires sudo)...${RESET}"
  if sudo sed -i '/Environment="PATH=/a Environment="OLLAMA_HOST=0.0.0.0"' "$svc" 2>/dev/null; then
    sudo systemctl daemon-reload 2>/dev/null || true
    echo -e "${GREEN}  OLLAMA_HOST=0.0.0.0 configured${RESET}"
  else
    echo -e "${YELLOW}  sudo failed — set OLLAMA_HOST=0.0.0.0 manually in ${svc}${RESET}"
  fi
}

# Try to start Ollama if it is not already running.
_start_ollama() {
  _ollama_running && return 0

  echo -e "${YELLOW}  Ollama is not running — attempting to start...${RESET}"

  # Systemd path
  if command -v systemctl >/dev/null 2>&1 && systemctl list-unit-files ollama.service &>/dev/null; then
    _ensure_ollama_host_env
    if sudo systemctl start ollama 2>/dev/null; then
      echo -e "${GREEN}  ollama.service started${RESET}"
      # Wait up to 10 s for the API to become ready
      local i=0
      while ! _ollama_running && [ $i -lt 10 ]; do sleep 1; i=$((i+1)); done
      _ollama_running && return 0
    fi
  fi

  # Fallback: background process
  if command -v ollama >/dev/null 2>&1; then
    echo -e "${YELLOW}  Starting ollama serve in background (OLLAMA_HOST=0.0.0.0)...${RESET}"
    OLLAMA_HOST=0.0.0.0 ollama serve >/tmp/ollama.log 2>&1 &
    local i=0
    while ! _ollama_running && [ $i -lt 10 ]; do sleep 1; i=$((i+1)); done
    _ollama_running && return 0
  fi

  echo -e "${RED}  Could not start Ollama automatically.${RESET}"
  echo -e "${YELLOW}  Run manually:  OLLAMA_HOST=0.0.0.0 ollama serve &${RESET}"
  return 1
}

# Pull a model if not already present. Non-fatal if Ollama is unreachable.
_pull_model_if_missing() {
  local model="$1"
  command -v ollama >/dev/null 2>&1 || return 0
  _ollama_running              || return 0
  if ollama list 2>/dev/null | grep -qF "${model%%:*}"; then
    echo -e "${GREEN}  Model ${model} already present${RESET}"
  else
    echo -e "${BLUE}  Pulling model ${model} (this may take a while)...${RESET}"
    ollama pull "$model" || echo -e "${YELLOW}  Pull failed — run: ollama pull ${model}${RESET}"
  fi
}

# ─────────────────────────────────────────────────────────────────
# Save .opencode.env BEFORE purge (unless --init)
# ─────────────────────────────────────────────────────────────────
SAVED_OPENCODE_ENV=""
if [ "${FORCE_RESET}" = false ] && [ -f "${SCRIPT_DIR}/${OPENCODE_ENV_FILE}" ]; then
  SAVED_OPENCODE_ENV="$(cat "${SCRIPT_DIR}/${OPENCODE_ENV_FILE}")"
fi

# ─────────────────────────────────────────────────────────────────
# Detect if runtime already configured
# ─────────────────────────────────────────────────────────────────
SKIP_PROVIDER_FORM=false
COMPOSE_PROFILES=()
if [ -n "${SAVED_OPENCODE_ENV}" ]; then
  set +u
  eval "$(echo "${SAVED_OPENCODE_ENV}" | sed 's/:[[:space:]]\+/=/g' | sed 's/\r//' | grep -E '^[A-Z_]+=.+')" 2>/dev/null || true
  set -u

  if [ "${OPENCODE_LOCAL_MODE:-}" = "false" ]; then
    SKIP_PROVIDER_FORM=true
  elif [ "${OPENCODE_LOCAL_MODE:-}" = "true" ] && \
       [ -n "${OPENCODE_LOCAL_PROVIDER_ID:-}" ] && \
       [ -n "${OPENCODE_LOCAL_BASE_URL:-}" ] && \
       [ -n "${OPENCODE_LOCAL_MODEL:-}" ]; then
    SKIP_PROVIDER_FORM=true
    if [ "${OPENCODE_LOCAL_PROVIDER_ID}" = "ollama" ]; then
      COMPOSE_PROFILES=(--profile local-llm)
    fi
  fi
fi

# ─────────────────────────────────────────────────────────────────
# LLM Runtime configuration (OpenCode v1.18.35 default or Local LLM)
# Additional API-key providers are managed from the Web UI Launch Form.
# ─────────────────────────────────────────────────────────────────
if [ "${SKIP_PROVIDER_FORM}" = true ]; then
  echo -e "${GREEN}LLM runtime already configured — skipping${RESET}"
  printf '%s\n' "${SAVED_OPENCODE_ENV}" > "${SCRIPT_DIR}/${OPENCODE_ENV_FILE}"
elif [ ! -t 0 ]; then
  echo -e "${GREEN}Non-interactive terminal — defaulting to zero-cost OpenCode v1.18.35 runtime${RESET}"
  cat > "${SCRIPT_DIR}/${OPENCODE_ENV_FILE}" <<EOF
# Batitong — OpenCode v1.18.35 default zero-cost runtime
# Generated by install-dev.sh on $(date '+%Y-%m-%d %H:%M:%S')
OPENCODE_LOCAL_MODE=false
EOF
else
  echo ""
  echo -e "${BOLD}${MAGENTA}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
  echo -e "  LLM RUNTIME CONFIGURATION (OpenCode v1.18.35)"
  echo -e "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${RESET}"
  echo ""
  echo -e "  ${CYAN}[1]${RESET} ${BOLD}OpenCode (Default, Zero-Cost)${RESET} — built-in free models; add external API keys anytime via Web UI Launch Form"
  echo -e "  ${CYAN}[2]${RESET} ${BOLD}Local LLM (Ollama / local-llm)${RESET} — self-hosted Ollama or local OpenAI-compatible runtime"
  echo ""

  while true; do
    read -r -p "$(echo -e "${YELLOW}Your choice [1/2] (default: 1): ${RESET}")" PROVIDER_TYPE
    PROVIDER_TYPE="${PROVIDER_TYPE:-1}"
    case "${PROVIDER_TYPE}" in
      1|opencode|OpenCode|default) PROVIDER_TYPE="opencode"; break ;;
      2|local|Local|ollama|Ollama) PROVIDER_TYPE="local"; break ;;
      *) echo -e "${RED}  Please enter 1 (OpenCode default) or 2 (Local LLM).${RESET}" ;;
    esac
  done

  if [ "${PROVIDER_TYPE}" = "opencode" ]; then
    cat > "${SCRIPT_DIR}/${OPENCODE_ENV_FILE}" <<EOF
# Batitong — OpenCode v1.18.35 default zero-cost runtime
# Generated by install-dev.sh on $(date '+%Y-%m-%d %H:%M:%S')
# Additional API-key providers can be added in the Web UI Launch Form.
OPENCODE_LOCAL_MODE=false
EOF
  else
    echo ""
    echo -e "${CYAN}Local LLM options:${RESET}"
    echo -e "  ${YELLOW}[1]${RESET} Ollama       (default: http://127.0.0.1:11434/v1)"
    echo -e "  ${YELLOW}[2]${RESET} llama.cpp    (llama-server, default: http://127.0.0.1:8081/v1)"
    echo -e "  ${YELLOW}[3]${RESET} Custom URL   (any local OpenAI-compatible endpoint)"
    echo ""

    while true; do
      read -r -p "$(echo -e "${YELLOW}Local engine [1/2/3] (default: 1): ${RESET}")" LOCAL_ENGINE
      LOCAL_ENGINE="${LOCAL_ENGINE:-1}"
      case "${LOCAL_ENGINE}" in
        1|ollama|Ollama)
          LOCAL_PROVIDER_ID="ollama"
          LOCAL_PROVIDER_NAME="Ollama (local)"
          DEFAULT_BASE_URL="http://127.0.0.1:11434/v1"
          COMPOSE_PROFILES=(--profile local-llm)
          break ;;
        2|llama*|llamacpp)
          LOCAL_PROVIDER_ID="llama.cpp"
          LOCAL_PROVIDER_NAME="llama-server (local)"
          DEFAULT_BASE_URL="http://127.0.0.1:8081/v1"
          break ;;
        3|custom|Custom)
          LOCAL_PROVIDER_ID="local"
          LOCAL_PROVIDER_NAME="Local model"
          DEFAULT_BASE_URL=""
          break ;;
        *) echo -e "${RED}  Please enter 1, 2 or 3.${RESET}" ;;
      esac
    done

    read -r -p "$(echo -e "${YELLOW}Base URL [${DEFAULT_BASE_URL}]: ${RESET}")" LOCAL_BASE_URL
    LOCAL_BASE_URL="${LOCAL_BASE_URL:-${DEFAULT_BASE_URL}}"
    while [ -z "${LOCAL_BASE_URL}" ]; do
      echo -e "${RED}  Base URL cannot be empty.${RESET}"
      read -r -p "$(echo -e "${YELLOW}Base URL: ${RESET}")" LOCAL_BASE_URL
    done

    read -r -p "$(echo -e "${YELLOW}Model name [qwen2.5-coder:7b]: ${RESET}")" LOCAL_MODEL
    LOCAL_MODEL="${LOCAL_MODEL:-qwen2.5-coder:7b}"

    read -r -s -p "$(echo -e "${YELLOW}API key (optional — leave empty if your local endpoint needs none): ${RESET}")" LOCAL_API_KEY
    echo ""

    cat > "${SCRIPT_DIR}/${OPENCODE_ENV_FILE}" <<EOF
# Batitong — LLM local-llm runtime config
# Generated by install-dev.sh on $(date '+%Y-%m-%d %H:%M:%S')
OPENCODE_LOCAL_MODE=true
OPENCODE_LOCAL_PROVIDER_ID=${LOCAL_PROVIDER_ID}
OPENCODE_LOCAL_PROVIDER_NAME=${LOCAL_PROVIDER_NAME}
OPENCODE_LOCAL_BASE_URL=${LOCAL_BASE_URL}
OPENCODE_LOCAL_MODEL=${LOCAL_MODEL}
EOF
    if [ -n "${LOCAL_API_KEY:-}" ]; then
      printf 'OPENCODE_LOCAL_API_KEY=%s\n' "${LOCAL_API_KEY}" >> "${SCRIPT_DIR}/${OPENCODE_ENV_FILE}"
    fi

    if [ "${LOCAL_PROVIDER_ID}" = "ollama" ] && command -v ollama >/dev/null 2>&1; then
      echo ""
      echo -e "${BLUE}Checking host Ollama...${RESET}"
      _start_ollama || true
      _pull_model_if_missing "${LOCAL_MODEL}" || true
    fi
  fi
fi

chmod 600 "${SCRIPT_DIR}/${OPENCODE_ENV_FILE}"
echo -e "${GREEN}${OPENCODE_ENV_FILE} written${RESET}"

# ─────────────────────────────────────────────────────────────────
# Stop stack + clean transient runtime caches + recreate
# ─────────────────────────────────────────────────────────────────
if [ "${FULL_PURGE}" = true ]; then
  echo -e "${BLUE}Stopping stack and purging images/build cache (--purge)...${RESET}"
  docker compose -f "$COMPOSE_FILE" down --remove-orphans --volumes --rmi local
  docker builder prune -f
else
  echo -e "${BLUE}Stopping existing stack...${RESET}"
  docker compose -f "$COMPOSE_FILE" down --remove-orphans
fi

echo -e "${BLUE}Cleaning transient OpenCode runtime caches...${RESET}"
for path in "${RUNTIME_CLEAN_PATHS[@]}"; do
  rm -rf "$path"
done

mkdir -p "${HOME}/.kube" "${HOME}/.android" \
  ./mcp/data/campaigns ./mcp/data/uploads ./reports ./sessions ./batitong-settings ./workflows

echo -e "${BLUE}Building and starting Batitong dev stack...${RESET}"
if [ "${FULL_PURGE}" = true ]; then
  docker compose -f "$COMPOSE_FILE" "${COMPOSE_PROFILES[@]}" build --no-cache
fi
docker compose -f "$COMPOSE_FILE" "${COMPOSE_PROFILES[@]}" up -d --build --force-recreate

echo -e "${GREEN}Batitong dev stack is up (OpenCode v1.18.35 + Toolbox + Web Console)${RESET}"
echo ""
echo -e "${BOLD}${CYAN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${RESET}"
echo -e "  ${GREEN}Web UI:${RESET}  http://127.0.0.1:8080"
echo -e "  ${BLUE}API is internal (proxied by the web UI at /api).${RESET}"
echo -e "${BOLD}${CYAN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${RESET}"
