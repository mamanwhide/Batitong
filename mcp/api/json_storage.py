"""
Batitong Dashboard — JSON Storage Layer

Reads/writes all data from filesystem JSON files.
No database. Pure JSON file storage.

Directory layout:
    data/
    ├── projects.json
    ├── targets.json
    ├── campaigns/
    │   └── camp_XXXX.json
    ├── infrastructure/
    │   └── camp_XXXX.json
    ├── vulnerabilities/
    │   └── camp_XXXX.json
    ├── logs/
    │   └── camp_XXXX.log        (raw tool output, read-only for the web API)
    └── reports/
        └── *.md
"""

import json
import os
import re
from pathlib import Path
from typing import Any, Dict, List, Optional

# Resolve data directory relative to the MCP server root
_API_DIR = Path(__file__).resolve().parent          # .../server/api
_SERVER_DIR = _API_DIR.parent                        # .../server
DATA_DIR = _SERVER_DIR / "data"

PROJECTS_FILE = DATA_DIR / "projects.json"
TARGETS_FILE = DATA_DIR / "targets.json"
CAMPAIGNS_DIR = DATA_DIR / "campaigns"
INFRASTRUCTURE_DIR = DATA_DIR / "infrastructure"
VULNERABILITIES_DIR = DATA_DIR / "vulnerabilities"
REPORTS_DIR = DATA_DIR / "reports"
LOGS_DIR = DATA_DIR / "logs"
ARTIFACTS_DIR = DATA_DIR / "artifacts"   # per-campaign evidence (screenshots, dumps)
LESSONS_FILE = DATA_DIR / "lessons.json"  # self-improvement store (evidence-backed)
MODEL_STATS_FILE = DATA_DIR / "model_stats.json"  # adaptive model-routing scores
ACCESS_DIR = DATA_DIR / "access"          # per-campaign compromise state (footholds)
BLACKBOARD_DIR = DATA_DIR / "blackboard"  # per-campaign facts/intents/hints (Phase 2A)

# ---------------------------------------------------------------------------
# Evidence-artifact policy — SINGLE SOURCE OF TRUTH
# ---------------------------------------------------------------------------
# Shared by the SAVE side (live_push.save_artifact) and the SERVE side
# (http_server get_artifact / list_artifacts). Defining the allowlist, the
# name-validator and the size cap ONCE here guarantees the two sides can never
# drift (a file that saves but serves as octet-stream, or passes the save
# allowlist yet fails the serve regex).
ARTIFACT_EXT_MIME: Dict[str, str] = {
    "png": "image/png", "jpg": "image/jpeg", "jpeg": "image/jpeg",
    "webp": "image/webp", "gif": "image/gif",
    "txt": "text/plain", "log": "text/plain", "json": "application/json",
    "csv": "text/csv", "har": "application/json",
    "pcap": "application/vnd.tcpdump.pcap",
    # Collectable loot / data files. Served download-only (the serve route sets
    # Content-Disposition: attachment for every non-image type), and the set
    # deliberately excludes anything the browser can execute or render inline
    # (no svg / html / js / exe / sh / php), so a served artifact can never run.
    "sql": "text/plain", "env": "text/plain", "conf": "text/plain",
    "cfg": "text/plain", "ini": "text/plain", "yaml": "text/plain",
    "yml": "text/plain", "xml": "text/plain", "pem": "text/plain",
    "key": "text/plain", "ppk": "text/plain", "ovpn": "text/plain",
    "md": "text/plain", "list": "text/plain", "hash": "text/plain",
    "db": "application/octet-stream", "sqlite": "application/octet-stream",
    "dump": "application/octet-stream", "bak": "application/octet-stream",
    "zip": "application/octet-stream", "tar": "application/octet-stream",
    "gz": "application/octet-stream", "tgz": "application/octet-stream",
    "kdbx": "application/octet-stream", "p12": "application/octet-stream",
    "pfx": "application/octet-stream", "pcapng": "application/octet-stream",
    "pdf": "application/octet-stream", "xlsx": "application/octet-stream",
    "docx": "application/octet-stream",
}
ARTIFACT_MAX_BYTES = 8 * 1024 * 1024  # 8 MB cap per artifact
# A validated artifact path segment (campaign id / filename): no traversal.
ARTIFACT_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]+$")


def safe_artifact_token(value: str, fallback: str = "x") -> str:
    """Sanitize a path segment to the artifact charset (no traversal). Used by
    the SAVE side to coerce an agent-supplied name into a servable one that is
    guaranteed to satisfy ``ARTIFACT_NAME_RE``."""
    v = re.sub(r"[^A-Za-z0-9_.-]", "", str(value or "")).strip(".") or fallback
    return v[:80]


def _safe_segment(value: str) -> Optional[str]:
    """Return a filesystem-safe id segment, or ``None`` if it contains any path
    traversal. Applied to every externally-influenced id (campaign_id) before it
    is used to build a per-record file path, so a crafted id such as ``../foo``
    or one carrying an encoded separator can never escape its data directory.
    Legitimate ids (``camp_YYYYMMDD_<hex>``, ``tgt_<hex>`` …) always pass."""
    v = str(value or "").strip()
    if not v or "/" in v or "\\" in v or ".." in v or "\x00" in v:
        return None
    return v


def _within(path: Path, base: Path) -> bool:
    """True iff ``path`` resolves to a location inside ``base`` (containment)."""
    try:
        base_r = base.resolve()
        return path == base_r or str(path).startswith(str(base_r) + os.sep)
    except OSError:
        return False


# ---------------------------------------------------------------------------
# Generic helpers
# ---------------------------------------------------------------------------

def _read_json(path: Path) -> Any:
    """Read and parse a JSON file. Returns [] if file not found."""
    if not path.exists():
        return []
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def _write_json(path: Path, data: Any) -> None:
    """Write data as pretty-printed JSON, atomically and owner-only.

    Dashboard storage is now the RAW evidence plane, so every JSON file may
    contain secrets/PII. Keep files 0600 and their directories 0700; the
    web-api/opencode containers both run as root and remain able to read them.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path.parent, 0o700)
    except OSError:
        pass
    tmp = path.with_name(path.name + ".tmp")
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)
    try:
        os.chmod(tmp, 0o600)
    except OSError:
        pass
    os.replace(tmp, path)


# ---------------------------------------------------------------------------
# Projects
# ---------------------------------------------------------------------------

def load_projects() -> List[Dict[str, Any]]:
    """Load all projects from projects.json."""
    return _read_json(PROJECTS_FILE)


def load_project(project_id: str) -> Optional[Dict[str, Any]]:
    """Load a single project by ID."""
    for p in load_projects():
        if p.get("id") == project_id:
            return p
    return None


def save_project(project: Dict[str, Any]) -> None:
    """Upsert a project into projects.json."""
    projects = load_projects()
    for i, p in enumerate(projects):
        if p.get("id") == project.get("id"):
            projects[i] = project
            _write_json(PROJECTS_FILE, projects)
            return
    projects.append(project)
    _write_json(PROJECTS_FILE, projects)


# ---------------------------------------------------------------------------
# Targets
# ---------------------------------------------------------------------------

def load_targets() -> List[Dict[str, Any]]:
    """Load all targets from targets.json."""
    return _read_json(TARGETS_FILE)


def load_target(target_id: str) -> Optional[Dict[str, Any]]:
    """Load a single target by ID."""
    for t in load_targets():
        if t.get("id") == target_id:
            return t
    return None


def save_target(target: Dict[str, Any]) -> None:
    """Upsert a target into targets.json."""
    targets = load_targets()
    for i, t in enumerate(targets):
        if t.get("id") == target.get("id"):
            targets[i] = target
            _write_json(TARGETS_FILE, targets)
            return
    targets.append(target)
    _write_json(TARGETS_FILE, targets)


def load_lessons() -> List[Dict[str, Any]]:
    """Load the self-improvement lessons store (evidence-backed, additive)."""
    data = _read_json(LESSONS_FILE)
    return data if isinstance(data, list) else []


def save_lessons(lessons: List[Dict[str, Any]]) -> None:
    """Persist the lessons store."""
    _write_json(LESSONS_FILE, lessons)


def load_model_stats() -> Dict[str, Any]:
    """Load the adaptive model-routing store: per-scope, per-model result quality
    accumulated across runs (used to route launches to the best model per stack)."""
    data = _read_json(MODEL_STATS_FILE)
    return data if isinstance(data, dict) else {}


def save_model_stats(stats: Dict[str, Any]) -> None:
    """Persist the adaptive model-routing store."""
    _write_json(MODEL_STATS_FILE, stats)


def load_access(campaign_id: str) -> List[Dict[str, Any]]:
    """Load the per-campaign compromise-state store (obtained footholds:
    tokens / credentials / shells / hosts) used to chain findings end-to-end."""
    cid = _safe_segment(campaign_id)
    if not cid:
        return []
    data = _read_json(ACCESS_DIR / f"{cid}.json")
    return data if isinstance(data, list) else []


def save_access(campaign_id: str, items: List[Dict[str, Any]]) -> None:
    """Persist the per-campaign compromise-state store."""
    _write_json(ACCESS_DIR / f"{campaign_id}.json", items)


# ---------------------------------------------------------------------------
# Campaigns
# ---------------------------------------------------------------------------

def load_campaigns() -> List[Dict[str, Any]]:
    """Load all campaigns from campaigns/ directory."""
    campaigns = []
    if CAMPAIGNS_DIR.exists():
        for f in sorted(CAMPAIGNS_DIR.glob("*.json")):
            data = _read_json(f)
            if isinstance(data, dict):
                campaigns.append(data)
            elif isinstance(data, list):
                campaigns.extend(data)
    return campaigns


def load_campaign(campaign_id: str) -> Optional[Dict[str, Any]]:
    """Load a single campaign by ID."""
    cid = _safe_segment(campaign_id)
    if not cid:
        return None
    # Try direct file first
    direct = CAMPAIGNS_DIR / f"{cid}.json"
    if direct.exists():
        data = _read_json(direct)
        if isinstance(data, dict):
            return data
    # Fallback: scan all campaign files
    for c in load_campaigns():
        if c.get("id") == campaign_id:
            return c
    return None


def save_campaign(campaign: Dict[str, Any]) -> None:
    """Save a campaign to campaigns/<campaign_id>.json."""
    campaign_id = campaign.get("id", "unknown")
    path = CAMPAIGNS_DIR / f"{campaign_id}.json"
    _write_json(path, campaign)


def delete_campaign(campaign_id: str) -> Dict[str, bool]:
    """
    Permanently remove a campaign and its associated per-campaign data files
    (findings, infrastructure, access, blackboard). Report files under REPORTS_DIR
    are intentionally left untouched — they are the engagement deliverable and
    are listed independently on the Reports page.

    Returns a map of {file_kind: removed?} for each candidate file.
    """
    cid = _safe_segment(campaign_id)
    if not cid:
        return {}
    candidates = {
        "campaign": CAMPAIGNS_DIR / f"{cid}.json",
        "vulnerabilities": VULNERABILITIES_DIR / f"{cid}.json",
        "infrastructure": INFRASTRUCTURE_DIR / f"{cid}.json",
        "access": ACCESS_DIR / f"{cid}.json",
        "blackboard": BLACKBOARD_DIR / f"{cid}.json",
        "blackboard_lock": BLACKBOARD_DIR / f"{cid}.lock",
        "blackboard_audit": BLACKBOARD_DIR / f"{cid}.dispatch.jsonl",
    }
    removed: Dict[str, bool] = {}
    for kind, path in candidates.items():
        try:
            if path.exists():
                path.unlink()
                removed[kind] = True
            else:
                removed[kind] = False
        except OSError:
            removed[kind] = False

    # Remove the per-campaign artifacts directory (screenshots / extraction files).
    import shutil
    art_dir = ARTIFACTS_DIR / cid
    try:
        if art_dir.exists():
            shutil.rmtree(art_dir)
            removed["artifacts"] = True
        else:
            removed["artifacts"] = False
    except OSError:
        removed["artifacts"] = False
    return removed


# ---------------------------------------------------------------------------
# Infrastructure
# ---------------------------------------------------------------------------

def load_infrastructure(campaign_id: str) -> List[Dict[str, Any]]:
    """Load infrastructure nodes for a campaign."""
    cid = _safe_segment(campaign_id)
    if not cid:
        return []
    path = INFRASTRUCTURE_DIR / f"{cid}.json"
    data = _read_json(path)
    if isinstance(data, list):
        return data
    return []


def save_infrastructure(campaign_id: str, nodes: List[Dict[str, Any]]) -> None:
    """Save infrastructure nodes for a campaign."""
    path = INFRASTRUCTURE_DIR / f"{campaign_id}.json"
    _write_json(path, nodes)


# ---------------------------------------------------------------------------
# Vulnerabilities
# ---------------------------------------------------------------------------

def load_vulnerabilities(campaign_id: str) -> List[Dict[str, Any]]:
    """Load vulnerabilities for a campaign."""
    cid = _safe_segment(campaign_id)
    if not cid:
        return []
    path = VULNERABILITIES_DIR / f"{cid}.json"
    data = _read_json(path)
    if isinstance(data, list):
        return data
    return []


def load_all_vulnerabilities() -> List[Dict[str, Any]]:
    """Load all vulnerabilities from all campaign files."""
    all_vulns = []
    if VULNERABILITIES_DIR.exists():
        for f in sorted(VULNERABILITIES_DIR.glob("*.json")):
            data = _read_json(f)
            if isinstance(data, list):
                all_vulns.extend(data)
    return all_vulns


def load_vulnerability(vuln_id: str) -> Optional[Dict[str, Any]]:
    """Load a single vulnerability by ID (scans all files)."""
    for v in load_all_vulnerabilities():
        if v.get("id") == vuln_id:
            return v
    return None


def save_vulnerabilities(campaign_id: str, vulns: List[Dict[str, Any]]) -> None:
    """Save vulnerabilities for a campaign."""
    path = VULNERABILITIES_DIR / f"{campaign_id}.json"
    _write_json(path, vulns)


# ---------------------------------------------------------------------------
# Vulnerability helpers
# ---------------------------------------------------------------------------

def _normalize_vulnerability_status(status: Any) -> str:
    return str(status or "unconfirmed").strip().lower()


def _is_open_vulnerability(vuln: Dict[str, Any]) -> bool:
    status = _normalize_vulnerability_status(vuln.get("status"))
    return status not in {"remediated", "resolved", "closed", "fixed"}


def count_open_vulnerabilities_for_campaign(campaign_id: str) -> int:
    return sum(1 for vuln in load_vulnerabilities(campaign_id) if _is_open_vulnerability(vuln))


def count_open_vulnerabilities_for_target(target_id: str) -> int:
    total = 0
    for campaign in load_campaigns():
        if campaign.get("target_id") == target_id:
            total += count_open_vulnerabilities_for_campaign(campaign.get("id", ""))
    return total


# ---------------------------------------------------------------------------
# Reports (Markdown)
# ---------------------------------------------------------------------------

def load_report_content(report_path: str) -> Optional[str]:
    """
    Load a markdown report file, constrained to the data directory.

    ``report_path`` is server-generated and is one of:
      - A data-dir-relative path like ``/reports/filename.md``
      - A bare filename resolved inside the reports dir

    Resolution is containment-checked (the resolved file MUST stay inside
    DATA_DIR / REPORTS_DIR): a traversing or absolute path is refused, so this
    helper can never be turned into an arbitrary-file-read primitive.
    """
    raw = str(report_path or "")

    # (1) DATA_DIR-relative (e.g. "/reports/foo.md")
    clean = raw.lstrip("/")
    if clean:
        candidate = (DATA_DIR / clean).resolve()
        if _within(candidate, DATA_DIR) and candidate.is_file():
            return candidate.read_text(encoding="utf-8")

    # (2) bare filename inside the reports dir
    fname = Path(raw).name
    if fname:
        candidate = (REPORTS_DIR / fname).resolve()
        if _within(candidate, REPORTS_DIR) and candidate.is_file():
            return candidate.read_text(encoding="utf-8")

    return None


def list_reports() -> List[str]:
    """List all report filenames."""
    if REPORTS_DIR.exists():
        return [f.name for f in sorted(REPORTS_DIR.glob("*.md"))]
    return []

# ---------------------------------------------------------------------------
# Session logs (terminal output stream)
# ---------------------------------------------------------------------------

def session_log_path(campaign: Dict[str, Any]) -> Optional[Path]:
    """
    Resolve the raw tool-output log file for a campaign, if one exists.

    Resolution order:
      1. ``data/logs/<campaign_id>.log``  (preferred, if a session tees there)
      2. ``data/logs/<session_id>.log``
      3. the ``data/logs/launch_<id>.log`` that drove THIS campaign — correlated
         by the campaign's ``session_id`` (and id) appearing in the launch
         output. This is what POST /launch captures (the opencode run's stdout:
         todos, ``batitong_* {...}`` tool calls, and narrative), so the
         campaign terminal can stream meaningful live progress.

    The web API only ever *reads* this file — it never creates or writes it.

    Returns the first existing candidate path, or ``None`` if no log is present
    yet (e.g. the session just started, or this campaign predates log capture).
    """
    candidates = []
    cid = str(campaign.get("id", "")).strip()
    sid = str(campaign.get("session_id", "")).strip()
    if cid:
        candidates.append(LOGS_DIR / f"{cid}.log")
    if sid:
        candidates.append(LOGS_DIR / f"{sid}.log")
    for path in candidates:
        if path.exists() and path.is_file():
            return path
    return _find_launch_log_for_campaign(cid, sid)


def _find_launch_log_for_campaign(cid: str, sid: str) -> Optional[Path]:
    """
    Find the most recent ``launch_*.log`` whose output references this campaign.

    The opencode run prints the ``dashboard_init_campaign`` call verbatim, e.g.
    ``batitong_dashboard_init_campaign {"session_id":"51f6222a", ...}`` — so the
    campaign's 8-char ``session_id`` (or full id) uniquely identifies its launch
    log. Scans newest-first and returns the first match.
    """
    if not LOGS_DIR.exists():
        return None
    needles = []
    if sid:
        needles.append(f'"session_id":"{sid}"')
        needles.append(f'"session_id": "{sid}"')
    if cid:
        needles.append(cid)
    if not needles:
        return None
    try:
        logs = sorted(
            LOGS_DIR.glob("launch_*.log"),
            key=lambda p: p.stat().st_mtime,
            reverse=True,
        )
    except OSError:
        return None
    for lp in logs:
        try:
            content = lp.read_text(encoding="utf-8", errors="replace")
            # Old logs may contain provider-redaction tokens around session_id.
            # Correlate against the raw value, never the token.
            if "__BTNG_SEC_" in content:
                from api.redaction import detokenize_text
                content = detokenize_text(content)
        except OSError:
            continue
        if any(n in content for n in needles):
            return lp
    return None


# ---------------------------------------------------------------------------
# Lookup helpers
# ---------------------------------------------------------------------------

def find_target_by_host_or_ip(host: Optional[str] = None, ip: Optional[str] = None) -> Optional[Dict[str, Any]]:
    """
    Find a target by host or IP.
    Host match is case-insensitive, with subdomain fallback:
    - Exact match wins
    - Then: if queried host is a subdomain of a stored target host, return that target
      (e.g. wp.example.com -> example.com)
    """
    host_norm = (host or "").strip().lower()
    # Strip scheme/path if accidentally included (e.g. https://example.com)
    if "://" in host_norm:
        host_norm = host_norm.split("://", 1)[1].split("/")[0]
    ip_norm = (ip or "").strip()

    subdomain_match = None

    for t in load_targets():
        t_host = str(t.get("host", "")).strip().lower()
        t_ip = str(t.get("ip", "")).strip()

        # Exact match — highest priority
        if host_norm and t_host == host_norm:
            return t
        if ip_norm and t_ip == ip_norm:
            return t

        # Subdomain match — queried host ends with .{stored_host}
        if host_norm and t_host and host_norm.endswith("." + t_host):
            if subdomain_match is None:
                subdomain_match = t

    return subdomain_match


def find_project_by_target_id(target_id: Optional[str]) -> Optional[Dict[str, Any]]:
    """Find the unique project linked to a target_id."""
    if not target_id:
        return None

    for p in load_projects():
        if p.get("target_id") == target_id:
            return p

    return None