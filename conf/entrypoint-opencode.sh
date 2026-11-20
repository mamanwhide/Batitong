#!/usr/bin/env bash
set -u
# PAS de set -e global (contrôlé manuellement)

log() {
  printf '[%s] %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$*"
}

fatal() {
  log "FATAL: $*"
  exit 1
}

#######################################
# Paths
#######################################
AGENTS_DIR="/root/.opencode/agents"
DEFAULT_AGENTS="/opt/batitong/default-agents"
DEFAULT_WORKFLOWS="/opt/batitong/default-workflows"
DEFAULT_SKILLS="/opt/batitong/default-skills"
SKILLS_DIR="/root/.config/opencode/skills"
WORKFLOWS_DIR="/opt/batitong/mcp/server/src/tools/workflows/"
OPENCODE_CONFIG_FILE="/root/.config/opencode/opencode.json"
OPENCODE_SHARE_DIR="/root/.local/share/opencode"
APPLY_SCRIPT="/root/conf/apply-settings.sh"

#######################################
# Sanity checks
#######################################
[ -d "$DEFAULT_AGENTS" ] || fatal "Default agents dir missing: $DEFAULT_AGENTS"

if command -v /usr/local/bin/opencode >/dev/null 2>&1; then
  log "OpenCode version: $(/usr/local/bin/opencode --version 2>/dev/null || echo unknown)"
fi

#######################################
# Prepare directories (bind-mount safe)
#######################################
log "Preparing directories"
mkdir -p \
  "$AGENTS_DIR" \
  "$SKILLS_DIR" \
  "$WORKFLOWS_DIR" \
  "$(dirname "$OPENCODE_CONFIG_FILE")" \
  "$OPENCODE_SHARE_DIR"

#######################################
# Seed agents (VOLUME-SAFE — MUST run BEFORE apply-settings.sh)
#######################################
log "Checking agents directory"

if [ -z "$(ls -A "$AGENTS_DIR" 2>/dev/null)" ]; then
  log "Agents dir empty → seeding from image"

  if ! cp -a "$DEFAULT_AGENTS/." "$AGENTS_DIR/"; then
    fatal "Failed to seed agents"
  fi

  log "Agents seeded successfully"
else
  log "Agents dir already populated → skip"
fi

#######################################
# Seed skills (VOLUME-SAFE)
# opencode loads skills from /root/.config/opencode/skills. On a fresh
# install the bind-mounted batitong-settings is empty, so seed the default
# skills baked into the image (each SKILL.md carries name/description
# frontmatter so opencode registers them for the `skill` tool).
#######################################
log "Checking skills directory"

if [ -z "$(ls -A "$SKILLS_DIR" 2>/dev/null)" ]; then
  log "Skills dir empty → seeding from image"

  if [ -d "$DEFAULT_SKILLS" ] && ! cp -a "$DEFAULT_SKILLS/." "$SKILLS_DIR/"; then
    fatal "Failed to seed skills"
  fi

  log "Skills seeded successfully"
else
  log "Skills dir already populated → skip"
fi

#######################################
# Seed & sync workflows (VOLUME-SAFE)
#######################################
log "Syncing workflows directory from image defaults"

if [ -d "$DEFAULT_WORKFLOWS" ]; then
  if ! cp -af "$DEFAULT_WORKFLOWS/." "$WORKFLOWS_DIR/"; then
    fatal "Failed to sync workflows"
  fi
  log "Workflows synced successfully"
fi

#######################################
# Apply OpenCode config (ALWAYS, after agents/skills are present)
#######################################
log "Applying OpenCode configuration (forced)"

log "Runtime environment variables available:"
# Redact secret values (anything whose name contains KEY/TOKEN/SECRET/PASSWORD)
env | grep -E '^(OPENCODE_|BATITONG_)' | sed -E 's/^([^=]*(KEY|TOKEN|SECRET|PASSWORD)[^=]*)=.*/\1=REDACTED/I' || true

[ -x "$APPLY_SCRIPT" ] || fatal "Apply script not executable: $APPLY_SCRIPT"

if ! "$APPLY_SCRIPT"; then
  fatal "apply-settings failed"
fi

#######################################
# Final state summary (debug friendly)
#######################################
log "Final agent directory content:"
ls -la "$AGENTS_DIR"


#######################################
# OpenCode session / report archive watcher
#######################################
# NOTE: OpenCode >= 1.17 stores conversation sessions in a SQLite database
# (~/.local/share/opencode/opencode.db) instead of flat markdown files at "/".
# The Batitong artefacts users actually consume are written directly by the
# MCP server: launch transcripts -> mcp/data/logs/launch_*.log, campaigns ->
# mcp/data/campaigns/, and reports -> mcp/data/reports/ (all host-visible).
#
# The old "inotifywait -m /" markdown watcher relied on the legacy fork
# dumping *.md at the filesystem root; the official binary never does this, so
# that watcher became a permanent no-op that still recursively watched the
# ENTIRE filesystem. It is replaced below with a lean, SCOPED archiver that
# only mirrors stray markdown from the working directory into sessions/ as a
# convenience — without watching all of "/".

SESSIONS_DIR="/root/.local/share/opencode/sessions"
WATCH_DIR="${DM_WORKDIR:-/root}"

log "Preparing OpenCode sessions directory"
mkdir -p "$SESSIONS_DIR"

if command -v inotifywait >/dev/null 2>&1; then
  log "Starting scoped markdown archiver (inotify on $WATCH_DIR)"
  inotifywait -m "$WATCH_DIR" \
    -e create -e moved_to -e close_write \
    --format '%w%f' 2>/dev/null |
  while read -r path; do
    case "$path" in
      *.md) ;;
      *) continue ;;
    esac
    [ -f "$path" ] || continue

    file="$(basename "$path")"
    dst="$SESSIONS_DIR/$file"
    if [ -f "$dst" ]; then
      ts=$(date '+%Y%m%d-%H%M%S')
      dst="$SESSIONS_DIR/${file%.md}-$ts.md"
    fi
    log "Markdown archived → $path → $dst"
    cp -f "$path" "$dst"
  done &
else
  log "inotifywait unavailable → markdown archiver disabled (sessions live in opencode.db)"
fi

#######################################
# Start main process
#######################################
log "Starting main process: $*"
exec "$@"