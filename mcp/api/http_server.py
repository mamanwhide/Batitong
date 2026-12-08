"""
Batitong — Web API Server (FastAPI)

A thin HTTP gateway that exposes the existing JSON flat-file storage
(`json_storage.py`) and live-push data to the React web frontend.

Design contract (see docs/frontend-design.md and docs/campaign-runtime.md):
  - READS campaign/vulnerability/infrastructure/report data.
  - WRITE surfaces are deliberately narrow: POST /launch and /prompt (spawn
    the existing batitong CLI), campaign lifecycle (stop/continue/delete), and
    the Phase 1 campaign runtime (schedule/cancel a durable retest). The
    runtime never mutates findings and never executes tools itself.
  - Binds to 127.0.0.1 only — never exposed outside localhost.

Run:
    cd mcp
    uvicorn api.http_server:app --host 127.0.0.1 --port 8888 --reload
"""

from __future__ import annotations

import asyncio
import json
import os
import re
import secrets
import hashlib
import hmac
import shlex
import signal
import subprocess
import sys
import time
import urllib.request
import uuid
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import (
    FastAPI,
    File,
    HTTPException,
    Query,
    Request,
    UploadFile,
    WebSocket,
    WebSocketDisconnect,
)
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse
from pydantic import BaseModel, Field

from api import campaign_runtime as runtime_mod
from api import json_storage as store
from api.proxy_pool import PROXY_MANAGER

# Optional: faster live updates via filesystem notifications. uvicorn[standard]
# already ships watchfiles, but we degrade gracefully to plain polling if it is
# unavailable (per docs/frontend-design.md §14).
try:
    from watchfiles import awatch  # type: ignore

    _HAS_WATCHFILES = True
except Exception:  # pragma: no cover - defensive
    awatch = None  # type: ignore
    _HAS_WATCHFILES = False

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

API_PREFIX = "/api/v1"
HOST = os.getenv("BATITONG_API_HOST", "127.0.0.1")
PORT = int(os.getenv("BATITONG_API_PORT", "8888"))

# Repo root: .../Batitong  (mcp/api/http_server.py -> up 3)
_API_DIR = Path(__file__).resolve().parent
_REPO_ROOT = _API_DIR.parent.parent
_LAUNCH_SCRIPT = _REPO_ROOT / "batitong.sh"

# Name of the container that runs the `opencode run` pentest workers. The Stop
# endpoint execs into it to signal the in-container worker, which survives the
# death of the host-side launch client (docker exec does not propagate signals).
_WORKER_CONTAINER = os.getenv("BATITONG_WORKER_CONTAINER", "opencode")

# ---------------------------------------------------------------------------
# Dashboard authentication (single shared password, from the root .env).
#
# When DASHBOARD_PASSWORD is set, the UI must present a bearer token obtained
# from POST /auth/login before any data endpoint or live stream will answer.
# When it is empty/unset, auth is disabled and the dashboard is open (keeps
# existing installs working). The token is a deterministic HMAC of the password
# so it can be validated statelessly across worker restarts.
# ---------------------------------------------------------------------------

_DASHBOARD_PASSWORD = os.getenv("DASHBOARD_PASSWORD", "").strip()
_AUTH_REQUIRED = bool(_DASHBOARD_PASSWORD)
_AUTH_TOKEN = (
    hmac.new(
        b"batitong-dashboard-auth",
        _DASHBOARD_PASSWORD.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    if _AUTH_REQUIRED
    else ""
)

if not _AUTH_REQUIRED:
    print(
        "[batitong] WARNING: DASHBOARD_PASSWORD is not set — the dashboard is "
        "OPEN (no authentication). Set DASHBOARD_PASSWORD and keep the UI bound "
        "to loopback (DASHBOARD_BIND=127.0.0.1) unless you have a strong reason "
        "to expose this offensive control plane.",
        file=sys.stderr,
    )

# Endpoints reachable without a token (login flow + health probe).
_AUTH_PUBLIC_PATHS = {
    f"{API_PREFIX}/auth/login",
    f"{API_PREFIX}/auth/status",
    f"{API_PREFIX}/health",
}


def _token_valid(token: Optional[str]) -> bool:
    """Constant-time check of a presented bearer token."""
    if not _AUTH_REQUIRED:
        return True
    if not token:
        return False
    return hmac.compare_digest(token, _AUTH_TOKEN)


def _bearer_from_header(request: "Request") -> Optional[str]:
    header = request.headers.get("authorization", "")
    if header.lower().startswith("bearer "):
        return header[7:].strip()
    return None

# Allowed origins for the dev + built frontend.
_ALLOWED_ORIGINS = [
    "http://localhost:5173",
    "http://127.0.0.1:5173",
    "http://localhost:8080",
    "http://127.0.0.1:8080",
]

# Strict allow-list for report filenames (defense against path traversal).
_SAFE_FILENAME = re.compile(r"^[A-Za-z0-9._-]+\.md$")

# Target validation: hostname, IPv4, or CIDR. Intentionally conservative.
_SAFE_TARGET = re.compile(
    r"^(?:https?://)?"                                  # optional scheme
    r"(?:[A-Za-z0-9_-]+\.)*[A-Za-z0-9_-]+"              # hostname labels
    r"(?:/\d{1,2})?"                                    # optional CIDR suffix
    r"(?::\d{1,5})?$"                                   # optional port
)

# Launch session ids are server-generated hex tokens (16 chars).
_LAUNCH_ID_RE = re.compile(r"^[a-f0-9]{16}$")

# Disallowed control characters in a free-form operator prompt (keep \t \n).
_PROMPT_CTRL_CHARS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")

# Live handle on subprocesses spawned by POST /launch, keyed by launch_id, so the
# launch terminal WebSocket can detect when a launch finishes. Cleared on restart.
_LAUNCH_PROCS: "Dict[str, subprocess.Popen]" = {}

# Launch ids whose campaign has already been auto-finalized, so the reaper and the
# terminal followers never double-generate a report for the same launch.
_FINALIZED_LAUNCHES: "set[str]" = set()

# ---------------------------------------------------------------------------
# App
# ---------------------------------------------------------------------------

app = FastAPI(
    title="Batitong Web API",
    version="1.0.0",
    description="Read-only gateway over Batitong's JSON storage, plus a launch surface.",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=_ALLOWED_ORIGINS,
    allow_credentials=False,
    allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
    allow_headers=["Content-Type", "Authorization"],
)


# ---------------------------------------------------------------------------
# Authentication
# ---------------------------------------------------------------------------


@app.middleware("http")
async def _auth_guard(request: Request, call_next):
    """Gate every /api/v1 HTTP route behind the dashboard password token.

    Preflight (OPTIONS), the login flow, health, and any non-API path pass
    through untouched. WebSocket routes carry their own token check because
    HTTP middleware never sees them.
    """
    path = request.url.path
    if (
        not _AUTH_REQUIRED
        or request.method == "OPTIONS"
        or not path.startswith(API_PREFIX)
        or path in _AUTH_PUBLIC_PATHS
    ):
        return await call_next(request)

    if _token_valid(_bearer_from_header(request)):
        return await call_next(request)

    # <img>/<a>/EventSource cannot set an Authorization header, so scoped read-only
    # media and live SSE routes may authenticate via a ?token= query param (the same
    # dashboard token the SPA already holds).
    if (
        (
            path.startswith(f"{API_PREFIX}/artifacts/")
            or path.startswith(f"{API_PREFIX}/mobile/screenshot/")
            or (path.startswith(f"{API_PREFIX}/campaigns/") and path.endswith("/stream"))
        )
        and _token_valid(request.query_params.get("token"))
    ):
        return await call_next(request)

    return JSONResponse(status_code=401, content={"detail": "Authentication required"})


class LoginRequest(BaseModel):
    password: str = Field(..., min_length=1, max_length=512)


@app.get(f"{API_PREFIX}/auth/status")
def auth_status() -> Dict[str, Any]:
    """Tell the UI whether a password gate is active (no secrets revealed)."""
    return {"auth_required": _AUTH_REQUIRED}


@app.post(f"{API_PREFIX}/auth/login")
def auth_login(req: LoginRequest) -> Dict[str, Any]:
    """Exchange the shared password for a bearer token."""
    if not _AUTH_REQUIRED:
        # No gate configured — hand back an empty token so the client proceeds.
        return {"token": ""}
    if hmac.compare_digest(req.password, _DASHBOARD_PASSWORD):
        return {"token": _AUTH_TOKEN}
    raise HTTPException(status_code=401, detail="Invalid password")


# ---------------------------------------------------------------------------
# Normalization helpers
# ---------------------------------------------------------------------------

_OPEN_STATUSES = {"remediated", "resolved", "closed", "fixed"}


def _campaign_status(raw: Any) -> str:
    """Map internal campaign status to the frontend vocabulary."""
    s = str(raw or "").strip().lower()
    if s in {"running", "live", "in_progress", "active"}:
        return "live"
    if s == "partial":
        return "partial"
    # 'aborted' is NOT a failure: it is a deliberately/administratively ended run
    # (user Stop, model-fallback supersession, or orphan reconciliation). Surfacing
    # it as red "FAILED" made every stopped/retired campaign look like a crash and is
    # the main reason failures SEEM frequent. Give it its own neutral "stopped" state.
    if s == "aborted":
        return "stopped"
    if s in {"failed", "error"}:
        return "failed"
    return "completed"


def _shape_campaign(c: Dict[str, Any]) -> Dict[str, Any]:
    """Project a raw campaign record into the API response shape."""
    cid = c.get("id", "")
    stats = c.get("stats") or {}
    open_vulns = store.count_open_vulnerabilities_for_campaign(cid)

    target = store.load_target(c.get("target_id", "")) or {}

    return {
        "id": cid,
        "project_id": c.get("project_id", ""),
        "target_id": c.get("target_id", ""),
        "session_id": c.get("session_id", ""),
        "status": _campaign_status(c.get("status")),
        "raw_status": c.get("status", ""),
        "methodology": c.get("methodology", ""),
        "created_at": c.get("date", ""),
        "duration_seconds": c.get("duration_seconds", 0),
        "overall_risk": c.get("overall_risk", "none"),
        "target_host": target.get("host", ""),
        "target_ip": target.get("ip", ""),
        "engagement_mode": c.get("engagement_mode", "pentest"),
        "roe": c.get("roe") or {},
        "stats": {
            "total_findings": stats.get("total_findings", 0),
            "critical": stats.get("critical", 0),
            "high": stats.get("high", 0),
            "medium": stats.get("medium", 0),
            "low": stats.get("low", 0),
            "info": stats.get("info", 0),
            "exploited": stats.get("exploited", 0),
            "confirmed": stats.get("confirmed", 0),
            "suspected": stats.get("suspected", stats.get("unconfirmed", 0)),
            "post_exploited": stats.get("post_exploited", 0),
            "cleaned_up": stats.get("cleaned_up", 0),
            "unconfirmed": stats.get("unconfirmed", stats.get("suspected", 0)),
        },
        "open_vulns": open_vulns,
        "report_path": c.get("report_path", ""),
        "executive_summary": c.get("executive_summary", ""),
        "coverage": c.get("coverage") or {},
    }


def _sort_campaigns(campaigns: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return sorted(campaigns, key=lambda c: c.get("created_at", ""), reverse=True)


def _filter_vulns(
    vulns: List[Dict[str, Any]],
    severity: Optional[str],
    status: Optional[str],
    category: Optional[str],
    agent: Optional[str],
) -> List[Dict[str, Any]]:
    def split(v: Optional[str]) -> Optional[set]:
        if not v:
            return None
        return {p.strip().lower() for p in v.split(",") if p.strip()}

    sev = split(severity)
    sta = split(status)
    cat = split(category)
    agt = split(agent)

    out = []
    for v in vulns:
        if sev and str(v.get("severity", "")).lower() not in sev:
            continue
        if sta and str(v.get("status", "")).lower() not in sta:
            continue
        if cat and str(v.get("category", "")).lower() not in cat:
            continue
        if agt and str(v.get("discovered_by_agent", "")).lower() not in agt:
            continue
        out.append(v)
    return out


def _sort_vulns(vulns: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Newest first, then by severity weight (critical → info) as a tiebreak."""
    weight = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

    def ts_key(v: Dict[str, Any]) -> str:
        return v.get("discovered_at") or v.get("created_at") or ""

    def sev_key(v: Dict[str, Any]) -> int:
        return weight.get(str(v.get("severity", "info")).strip().lower(), 4)

    # Stable two-pass sort: order by severity first, then by timestamp (newest
    # first). Python's stable sort keeps the severity order within one timestamp.
    ordered = sorted(vulns, key=sev_key)
    ordered.sort(key=ts_key, reverse=True)
    return ordered


def _shape_infra(campaign_id: str, nodes: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Project infrastructure nodes for the web UI, deriving each node's
    ``vulnerability_ids`` from the findings that reference it (``finding.node_id``).

    The edge list is DERIVED at read-time from the authoritative findings store
    rather than dual-written on push, so it can never drift from reality. Any
    ids explicitly set on the node are preserved and unioned in.
    """
    by_node: Dict[str, List[str]] = {}
    for v in store.load_vulnerabilities(campaign_id):
        nid = v.get("node_id")
        vid = v.get("id")
        if nid and vid:
            by_node.setdefault(str(nid), []).append(str(vid))

    out: List[Dict[str, Any]] = []
    for n in nodes:
        nn = dict(n)
        existing = [str(x) for x in (nn.get("vulnerability_ids") or [])]
        derived = by_node.get(str(nn.get("id")), [])
        # Union, de-duplicated, order-preserving (explicit ids first).
        nn["vulnerability_ids"] = list(dict.fromkeys([*existing, *derived]))
        out.append(nn)
    return out


def _shape_finding(v: Dict[str, Any]) -> Dict[str, Any]:
    """
    Project a stored vulnerability into the flat shape the web UI reads.

    The MCP ``dashboard_push_finding`` tool nests evidence under an ``evidence``
    object (commands / logs / explanation / raw_request / raw_response /
    payloads / screenshots / extracted_data), but the frontend expects flat
    ``evidence_*`` / ``raw_*`` keys. Without this projection the evidence never
    renders. Already-flat records pass through untouched.
    """
    out = dict(v)
    ev = v.get("evidence")
    if not isinstance(ev, dict):
        return out

    def _as_list(value: Any) -> List[str]:
        if isinstance(value, list):
            return [str(x) for x in value if str(x).strip()]
        if value is None or value == "":
            return []
        return [str(value)]

    def _as_text(value: Any) -> str:
        if isinstance(value, list):
            return "\n".join(str(x) for x in value)
        return "" if value is None else str(value)

    out.setdefault("evidence_commands", _as_list(ev.get("commands")))
    out.setdefault("evidence_logs", _as_text(ev.get("logs")))
    out.setdefault("evidence_explanation", _as_text(ev.get("explanation")))
    out.setdefault("raw_request", _as_text(ev.get("raw_request")))
    out.setdefault("raw_response", _as_text(ev.get("raw_response")))
    out.setdefault("evidence_payloads", _as_list(ev.get("payloads")))
    out.setdefault("evidence_screenshots", _as_list(ev.get("screenshots")))

    extracted = ev.get("extracted_data")
    if isinstance(extracted, (dict, list)):
        out.setdefault("evidence_extracted_data", json.dumps(extracted, indent=2))
    else:
        out.setdefault("evidence_extracted_data", "" if extracted is None else str(extracted))

    return out


def _host_of_endpoint(endpoint: Any) -> str:
    """Best-effort host extraction from an endpoint/URL, for the distinct
    affected-host count in the findings summary."""
    s = str(endpoint or "").strip()
    if not s:
        return ""
    if "://" in s:
        s = s.split("://", 1)[1]
    for sep in ("/", "?", "#"):
        if sep in s:
            s = s.split(sep, 1)[0]
    if "@" in s:
        s = s.split("@", 1)[1]
    if ":" in s:
        s = s.split(":", 1)[0]
    return s.strip().lower()


def _summarize_findings(vulns: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Server-side aggregate over ALL findings (not a page) for the Findings
    analytics band: severity/status distributions, exploitation posture
    (open vs exploited per severity), top categories & agents, avg CVSS, and
    the distinct affected-host count."""
    sev_order = ["critical", "high", "medium", "low", "info"]
    severity = {s: 0 for s in sev_order}
    status: Dict[str, int] = {}
    posture = {s: {"open": 0, "exploited": 0} for s in sev_order}
    categories: Dict[str, int] = {}
    agents: Dict[str, int] = {}
    hosts: "set[str]" = set()
    cvss_sum = 0.0
    cvss_n = 0
    exploited = 0

    open_states = {"suspected", "confirmed"}
    exploited_states = {"exploited", "post_exploited", "cleaned_up"}

    for v in vulns:
        sv = str(v.get("severity", "info")).strip().lower()
        if sv not in severity:
            sv = "info"
        severity[sv] += 1

        st = str(v.get("status", "")).strip().lower() or "unknown"
        status[st] = status.get(st, 0) + 1
        if st in open_states:
            posture[sv]["open"] += 1
        elif st in exploited_states:
            posture[sv]["exploited"] += 1
            exploited += 1

        cat = str(v.get("category", "")).strip().lower()
        if cat:
            categories[cat] = categories.get(cat, 0) + 1

        ag = str(v.get("discovered_by_agent", "")).strip().lower()
        if ag:
            agents[ag] = agents.get(ag, 0) + 1

        host = _host_of_endpoint(v.get("endpoint") or v.get("url") or "")
        if host:
            hosts.add(host)

        try:
            score = float(v.get("cvss_score") or 0)
        except (TypeError, ValueError):
            score = 0.0
        if score > 0:
            cvss_sum += score
            cvss_n += 1

    top_cats = sorted(categories.items(), key=lambda kv: (-kv[1], kv[0]))[:12]
    top_agents = sorted(agents.items(), key=lambda kv: (-kv[1], kv[0]))[:8]

    return {
        "total": len(vulns),
        "severity": severity,
        "status": status,
        "posture": posture,
        "categories": [{"key": k, "count": c} for k, c in top_cats],
        "agents": [{"key": k, "count": c} for k, c in top_agents],
        "avg_cvss": round(cvss_sum / cvss_n, 1) if cvss_n else 0.0,
        "hosts": len(hosts),
        "exploited": exploited,
    }


# ---------------------------------------------------------------------------
# Request models
# ---------------------------------------------------------------------------

class LaunchRequest(BaseModel):
    target: str = Field(..., min_length=1, max_length=253)
    flags: Optional[Dict[str, str]] = None


class PromptRequest(BaseModel):
    prompt: str = Field(..., min_length=1, max_length=8000)
    model: Optional[str] = Field(default=None, max_length=128)


class ScheduleRetestRequest(BaseModel):
    """Schedule a durable follow-up run for a campaign.

    Defaults are intentionally conservative: a one-off retest after 15 minutes,
    with no interval. The runtime's admission gate still defers it while the
    source campaign is live or the Zen account is in cooldown.
    """

    delay_seconds: int = Field(default=900, ge=0, le=7 * 24 * 3600)
    interval_seconds: int = Field(default=0, ge=0, le=7 * 24 * 3600)
    max_runs: int = Field(default=1, ge=1, le=10)
    reason: Optional[str] = Field(default=None, max_length=200)


# ---------------------------------------------------------------------------
# Health & system
# ---------------------------------------------------------------------------

@app.get(f"{API_PREFIX}/health")
def health() -> Dict[str, Any]:
    """Lightweight health check over storage + launch availability."""
    return {
        "healthy": True,
        "data_dir_exists": store.DATA_DIR.exists(),
        "launch_script_available": _LAUNCH_SCRIPT.exists(),
        "counts": {
            "projects": len(store.load_projects()),
            "targets": len(store.load_targets()),
            "campaigns": len(store.load_campaigns()),
        },
    }


# ---------------------------------------------------------------------------
# Projects & targets
# ---------------------------------------------------------------------------

@app.get(f"{API_PREFIX}/projects")
def get_projects() -> List[Dict[str, Any]]:
    return store.load_projects()


@app.get(f"{API_PREFIX}/targets")
def get_targets() -> List[Dict[str, Any]]:
    return store.load_targets()


# ---------------------------------------------------------------------------
# Campaigns
# ---------------------------------------------------------------------------

@app.get(f"{API_PREFIX}/campaigns")
def get_campaigns() -> List[Dict[str, Any]]:
    campaigns = [_shape_campaign(c) for c in store.load_campaigns()]
    return _sort_campaigns(campaigns)


@app.get(f"{API_PREFIX}/campaigns/{{campaign_id}}")
def get_campaign(campaign_id: str) -> Dict[str, Any]:
    c = store.load_campaign(campaign_id)
    if not c:
        raise HTTPException(status_code=404, detail="Campaign not found")
    return _shape_campaign(c)


# Artifact name-validator + ext→MIME map are imported from json_storage so the
# SERVE side here and the SAVE side (live_push.save_artifact) share ONE
# allowlist and can never drift (issue-A #1, single source of truth).
_ARTIFACT_NAME_RE = store.ARTIFACT_NAME_RE
_ARTIFACT_MIME = store.ARTIFACT_EXT_MIME


@app.get(f"{API_PREFIX}/artifacts/{{campaign_id}}/{{filename}}")
def get_artifact(campaign_id: str, filename: str,
                 disposition: str = Query(default="attachment")):
    """Serve a per-campaign evidence artifact (screenshot / redacted dump).

    Path-traversal safe: both segments are strictly sanitized AND the resolved
    path MUST stay inside the campaign's artifacts directory.

    ``disposition=inline`` lets the Evidence tab VIEW a text artifact's contents
    in-browser (text/plain, application/json, text/csv only); images are always
    inline; everything else is served as a download. ``nosniff`` blocks any
    content-type sniffing on the inline text path.
    """
    if (not _ARTIFACT_NAME_RE.match(campaign_id or "")
            or not _ARTIFACT_NAME_RE.match(filename or "")
            or ".." in campaign_id or ".." in filename):
        raise HTTPException(status_code=400, detail="Invalid artifact path")
    base_dir = (store.ARTIFACTS_DIR / campaign_id).resolve()
    target = (base_dir / filename).resolve()
    if not str(target).startswith(str(base_dir) + os.sep):
        raise HTTPException(status_code=400, detail="Invalid artifact path")
    if not target.is_file():
        raise HTTPException(status_code=404, detail="Artifact not found")
    ext = target.suffix.lower().lstrip(".")
    mime = _ARTIFACT_MIME.get(ext, "application/octet-stream")
    is_image = mime.startswith("image/")
    inline_text = mime in ("text/plain", "application/json", "text/csv")
    if is_image:
        headers: Dict[str, str] = {}
    elif disposition == "inline" and inline_text:
        headers = {
            "Content-Disposition": f'inline; filename="{target.name}"',
            "X-Content-Type-Options": "nosniff",
        }
    else:
        headers = {"Content-Disposition": f'attachment; filename="{target.name}"'}
    return FileResponse(str(target), media_type=mime, headers=headers)


@app.get(f"{API_PREFIX}/campaigns/{{campaign_id}}/vulnerabilities")
def get_campaign_vulnerabilities(
    campaign_id: str,
    severity: Optional[str] = None,
    status: Optional[str] = None,
    category: Optional[str] = None,
    agent: Optional[str] = None,
    limit: int = Query(default=100, ge=1, le=1000),
    offset: int = Query(default=0, ge=0),
) -> Dict[str, Any]:
    if not store.load_campaign(campaign_id):
        raise HTTPException(status_code=404, detail="Campaign not found")

    vulns = store.load_vulnerabilities(campaign_id)
    vulns = _filter_vulns(vulns, severity, status, category, agent)
    vulns = _sort_vulns(vulns)
    total = len(vulns)
    page = [_shape_finding(v) for v in vulns[offset: offset + limit]]
    return {"items": page, "total": total, "limit": limit, "offset": offset}


@app.get(f"{API_PREFIX}/campaigns/{{campaign_id}}/infrastructure")
def get_campaign_infrastructure(campaign_id: str) -> List[Dict[str, Any]]:
    if not store.load_campaign(campaign_id):
        raise HTTPException(status_code=404, detail="Campaign not found")
    return _shape_infra(campaign_id, store.load_infrastructure(campaign_id))


@app.get(f"{API_PREFIX}/campaigns/{{campaign_id}}/artifacts")
def get_campaign_artifacts(campaign_id: str) -> List[Dict[str, Any]]:
    """List a campaign's evidence artifacts (screenshots + redacted dumps).

    Read-only directory listing of the per-campaign artifact store, cross-linked
    to the finding that references each file. Contents are never returned here —
    the token-gated ``/artifacts/{cid}/{file}`` route serves the bytes.
    """
    if not store.load_campaign(campaign_id):
        raise HTTPException(status_code=404, detail="Campaign not found")
    if not _ARTIFACT_NAME_RE.match(campaign_id or "") or ".." in campaign_id:
        raise HTTPException(status_code=400, detail="Invalid campaign id")

    base_dir = store.ARTIFACTS_DIR / campaign_id
    if not base_dir.is_dir():
        return []

    # Reverse index: artifact filename -> the finding that references it, so the
    # UI can group evidence under its source finding (first reference wins).
    ref: Dict[str, Dict[str, str]] = {}
    for v in store.load_vulnerabilities(campaign_id):
        shots: List[str] = []
        ev = v.get("evidence")
        if isinstance(ev, dict) and isinstance(ev.get("screenshots"), list):
            shots += [str(s) for s in ev["screenshots"]]
        if isinstance(v.get("evidence_screenshots"), list):
            shots += [str(s) for s in v["evidence_screenshots"]]
        for s in shots:
            name = s.rstrip("/").split("/")[-1].split("?")[0]
            if name and name not in ref:
                ref[name] = {
                    "finding_id": str(v.get("id") or ""),
                    "finding_title": str(v.get("title") or ""),
                    "severity": str(v.get("severity") or ""),
                }

    out: List[Dict[str, Any]] = []
    for p in sorted(base_dir.iterdir(), key=lambda x: x.name):
        if not p.is_file():
            continue
        try:
            st = p.stat()
        except OSError:
            continue
        ext = p.suffix.lower().lstrip(".")
        mime = _ARTIFACT_MIME.get(ext, "application/octet-stream")
        link = ref.get(p.name, {})
        out.append({
            "filename": p.name,
            "url": f"{API_PREFIX}/artifacts/{campaign_id}/{p.name}",
            "content_type": mime,
            "is_image": mime.startswith("image/"),
            "bytes": st.st_size,
            "modified_at": datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).isoformat(),
            "finding_id": link.get("finding_id", ""),
            "finding_title": link.get("finding_title", ""),
            "severity": link.get("severity", ""),
        })
    # Linked artifacts first, then alphabetical by filename.
    out.sort(key=lambda a: (a["finding_id"] == "", a["filename"]))
    return out


# Toolbox container the agents run tools inside — the same one the MCP layer and
# the ADB bridge exec into. A file an agent extracted (e.g. /tmp/dump.sql) lives
# here; the retrieve route below pulls it into the served artifact store.
_TOOLBOX_CONTAINER = (
    os.getenv("DOCKER_CONTAINER_NAME") or os.getenv("MOBILE_CONTAINER") or "batitong"
)
# An absolute in-container file path: leading slash, no NUL/control chars.
_CONTAINER_PATH_RE = re.compile(r"^/[^\x00-\x1f]{1,4094}$")
# A safe single filename (no path separators / traversal) for a basename search.
_SAFE_BASENAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,119}$")
# Directories an agent realistically writes extracted files into. Loot 'file' paths
# parsed from evidence text are OFTEN just a filename or a relative path, so when the
# given path is not an existing absolute file we search these roots by BASENAME.
_RETRIEVE_SEARCH_ROOTS = (
    "/tmp", "/root", "/home", "/output", "/work", "/workspace", "/data", "/loot",
)


def _container_is_regular_file(path: str) -> bool:
    """True iff `path` is an existing regular file inside the toolbox container."""
    if not _CONTAINER_PATH_RE.match(path) or ".." in path:
        return False
    try:
        r = subprocess.run(
            ["docker", "exec", _TOOLBOX_CONTAINER, "stat", "-c", "%F", "--", path],
            capture_output=True, text=True, timeout=10,
        )
    except Exception:
        return False
    return r.returncode == 0 and "regular file" in (r.stdout or "")


def _resolve_container_file(raw_path: str) -> Optional[str]:
    """Resolve a loot reference to an ABSOLUTE in-container file path.

    Loot 'files' are parsed from evidence text and are frequently a bare filename
    (`dump.sql`) or a relative path (`loot/dump.sql`), not an absolute path — which is
    why a strict absolute-only check rejected them. Strategy:
      1. An existing absolute regular-file path -> use it directly.
      2. Otherwise take the BASENAME and search a bounded allowlist of likely output
         directories (first regular-file hit wins).
    Returns None when nothing safe/real resolves. Never uses a shell (argv only).
    """
    raw = (raw_path or "").strip().strip('"\'`')
    if not raw or "\x00" in raw or "\n" in raw:
        return None
    # 1) an absolute path that still exists as a regular file
    if raw.startswith("/") and ".." not in raw and _container_is_regular_file(raw):
        return raw
    # 2) basename search across the allowlisted output roots
    base = Path(raw).name
    if not _SAFE_BASENAME_RE.match(base):
        return None
    try:
        r = subprocess.run(
            ["docker", "exec", _TOOLBOX_CONTAINER, "find", *_RETRIEVE_SEARCH_ROOTS,
             "-maxdepth", "5", "-type", "f", "-name", base, "-print", "-quit"],
            capture_output=True, text=True, timeout=20,
        )
    except Exception:
        return None
    for line in (r.stdout or "").splitlines():
        hit = line.strip()
        if hit.startswith("/") and "\x00" not in hit:
            return hit
    return None


# Never fetch these hosts (cloud metadata / link-local) even for an in-scope target.
_BLOCKED_FETCH_HOSTS = {
    "169.254.169.254", "metadata.google.internal", "metadata", "[fd00:ec2::254]",
}


def _fetch_url_allowed(url: str) -> bool:
    """Only http(s), and never a cloud-metadata / link-local host (SSRF guard)."""
    if not url.startswith(("http://", "https://")):
        return False
    host = url.split("://", 1)[1].split("/", 1)[0].split("@")[-1]
    host = host.rsplit(":", 1)[0].strip("[]").lower() if not host.endswith("]") else host.lower()
    return host not in _BLOCKED_FETCH_HOSTS


def _source_url_for_file(finding: Optional[Dict[str, Any]], basename: str) -> str:
    """Derive the TARGET URL of a loot 'file' from its owning finding — many loot
    files are remote resources the agent DISCOVERED (e.g. an exposed /ftp/*.bak),
    not files saved in the container. Prefer a URL already in the evidence whose path
    ends with the basename; else construct <endpoint-dir>/<basename>."""
    if not finding or not basename:
        return ""
    base_l = basename.lower()
    ev = finding.get("evidence") if isinstance(finding.get("evidence"), dict) else {}
    blobs: List[str] = []
    for src in (finding.get("raw_response"), ev.get("raw_response"),
                finding.get("evidence_extracted_data"), ev.get("extracted_data"),
                finding.get("evidence_explanation"), ev.get("explanation"),
                finding.get("evidence_logs"), ev.get("logs")):
        if isinstance(src, list):
            src = "\n".join(str(x) for x in src)
        if src:
            blobs.append(str(src))
    blob = "\n".join(blobs)
    for m in _LOOT_URL_RE.finditer(blob):
        u = m.group(0).rstrip('.,;:!?)]}>"\'')
        pathpart = u.split("?", 1)[0].split("#", 1)[0]
        if pathpart.lower().rstrip("/").endswith(base_l):
            return u
    ep = str(finding.get("endpoint") or finding.get("url") or "").strip()
    if ep.startswith(("http://", "https://")):
        epath = ep.split("?", 1)[0].split("#", 1)[0]
        root = epath if epath.endswith("/") else epath.rsplit("/", 1)[0] + "/"
        return root + basename
    return ""


def _fetch_target_file(url: str, max_bytes: int) -> "tuple[bytes, str]":
    """Fetch an in-scope target URL from INSIDE the toolbox container (curl, argv only,
    protocol-restricted to http/https, size- and time-capped). Returns (data, error)."""
    try:
        r = subprocess.run(
            ["docker", "exec", _TOOLBOX_CONTAINER, "curl", "-sS", "-L",
             "--proto", "=http,https", "--proto-redir", "=http,https",
             "--max-redirs", "3", "--max-time", "30",
             "--max-filesize", str(max_bytes), "-o", "-", "--url", url],
            capture_output=True, timeout=45,
        )
    except Exception as exc:
        return b"", f"fetch error: {exc}"
    if r.returncode != 0:
        err = (r.stderr or b"").decode("utf-8", "replace").strip()[:200]
        return b"", err or f"curl exit {r.returncode}"
    return (r.stdout or b"")[:max_bytes], ""


def _fetch_remote_into_artifact(
    campaign_id: str, raw_path: str, finding_id: Optional[str]
) -> Optional[Dict[str, Any]]:
    """When a loot 'file' is not a live container file, try to fetch it from the TARGET
    (URL derived server-side from its finding) into the artifact store. Returns None
    when no URL can be derived; raises a helpful HTTP error when a URL exists but the
    fetch is blocked/failed so the operator can grab it manually."""
    base_name = Path((raw_path or "").strip().strip('"\'`')).name
    if not base_name:
        return None
    finding = None
    if finding_id:
        finding = next(
            (v for v in store.load_vulnerabilities(campaign_id)
             if str(v.get("id")) == str(finding_id)), None)
    src_url = _source_url_for_file(finding, base_name)
    if not src_url:
        return None
    ext = base_name.rsplit(".", 1)[-1].lower() if "." in base_name else ""
    if ext not in _ARTIFACT_MIME:
        raise HTTPException(status_code=415, detail=f"extension '.{ext}' not allowed for retrieval")
    if not _fetch_url_allowed(src_url):
        raise HTTPException(status_code=400, detail="refusing to fetch a metadata/link-local URL")
    data, err = _fetch_target_file(src_url, store.ARTIFACT_MAX_BYTES)
    if not data:
        raise HTTPException(
            status_code=502,
            detail=(f"'{base_name}' is a file on the TARGET (not the container). "
                    f"Automated fetch from {src_url} failed: {err}. Open the URL "
                    "directly to download it."))
    base = store.safe_artifact_token(base_name, "artifact")
    art_dir = store.ARTIFACTS_DIR / campaign_id
    art_dir.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(art_dir, 0o700)
    except OSError:
        pass
    dest = art_dir / base
    if dest.exists():
        stem = base[: -(len(ext) + 1)] if ext else base
        base = f"{stem}_{uuid.uuid4().hex[:6]}.{ext}"
        dest = art_dir / base
    dest.write_bytes(data)
    try:
        os.chmod(dest, 0o600)
    except OSError:
        pass
    mime = _ARTIFACT_MIME.get(ext, "application/octet-stream")
    return {
        "status": "fetched",
        "filename": base,
        "url": f"{API_PREFIX}/artifacts/{campaign_id}/{base}",
        "content_type": mime,
        "is_image": mime.startswith("image/"),
        "bytes": len(data),
        "source_url": src_url,
    }


class RetrieveArtifactRequest(BaseModel):
    path: str = Field(..., min_length=1, max_length=4096)
    finding_id: Optional[str] = Field(default=None, max_length=128)


@app.post(f"{API_PREFIX}/campaigns/{{campaign_id}}/artifacts/retrieve")
def retrieve_artifact(campaign_id: str, req: RetrieveArtifactRequest) -> Dict[str, Any]:
    """Pull a file an agent extracted INSIDE the toolbox container into the
    per-campaign artifact store, so its bytes can be viewed/downloaded in the
    Evidence tab instead of only showing the in-container path.

    SECURITY: operator-gated (auth middleware), the path is passed as argv to
    ``docker exec`` (never a shell, ``--`` ends option parsing) so it cannot
    inject; the file must be a regular file, its extension allowlisted, and its
    size within the same cap as saved artifacts.
    """
    if not store.load_campaign(campaign_id):
        raise HTTPException(status_code=404, detail="Campaign not found")
    if not _ARTIFACT_NAME_RE.match(campaign_id or "") or ".." in campaign_id:
        raise HTTPException(status_code=400, detail="Invalid campaign id")
    raw_path = (req.path or "").strip()
    if not raw_path:
        raise HTTPException(status_code=400, detail="path is required")
    # Loot 'file' references are often a bare filename or a relative path, not an
    # absolute one — resolve them to a real in-container file (absolute path, else a
    # basename search of the output dirs) before reading, so Retrieve works instead
    # of rejecting them outright.
    path = _resolve_container_file(raw_path)
    if not path:
        # Not a live container file. It may be a REMOTE target resource the agent
        # discovered (e.g. an exposed /ftp/*.bak) — try to fetch it from the target
        # using a URL derived from its finding.
        remote = _fetch_remote_into_artifact(campaign_id, raw_path, req.finding_id)
        if remote:
            return remote
        searched = ", ".join(_RETRIEVE_SEARCH_ROOTS)
        raise HTTPException(
            status_code=404,
            detail=(
                f"could not locate '{Path(raw_path).name}' as a file in the toolbox "
                f"container (searched {searched}), and no target URL was recorded in "
                "its finding. The evidence recorded a reference, not a downloadable file."
            ),
        )
    base = store.safe_artifact_token(Path(path).name, "artifact")
    ext = base.rsplit(".", 1)[-1].lower() if "." in base else ""
    if ext not in _ARTIFACT_MIME:
        raise HTTPException(
            status_code=415,
            detail=f"extension '.{ext}' not allowed for retrieval",
        )
    # 1) stat: confirm regular file + read the size (cheap probe).
    try:
        st = subprocess.run(
            ["docker", "exec", _TOOLBOX_CONTAINER, "stat", "-c", "%F|%s", "--", path],
            capture_output=True, text=True, timeout=10,
        )
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"container stat failed: {exc}")
    if st.returncode != 0:
        raise HTTPException(status_code=404, detail="file not found in toolbox container")
    ftype, _, size_s = st.stdout.strip().partition("|")
    if "regular file" not in ftype:
        raise HTTPException(status_code=400, detail=f"not a regular file ({ftype or 'unknown'})")
    try:
        size = int(size_s)
    except ValueError:
        size = 0
    if size <= 0:
        raise HTTPException(status_code=400, detail="empty file")
    if size > store.ARTIFACT_MAX_BYTES:
        raise HTTPException(
            status_code=413,
            detail=f"file exceeds {store.ARTIFACT_MAX_BYTES} bytes ({size})",
        )
    # 2) read the bytes from the container (capped defensively).
    try:
        rd = subprocess.run(
            ["docker", "exec", _TOOLBOX_CONTAINER, "cat", "--", path],
            capture_output=True, timeout=30,
        )
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"container read failed: {exc}")
    if rd.returncode != 0:
        raise HTTPException(status_code=502, detail="could not read file from container")
    raw = rd.stdout or b""
    if not raw:
        raise HTTPException(status_code=400, detail="empty file")
    if len(raw) > store.ARTIFACT_MAX_BYTES:
        raw = raw[: store.ARTIFACT_MAX_BYTES]
    # 3) persist into the per-campaign artifact store (dedupe on collision).
    art_dir = store.ARTIFACTS_DIR / campaign_id
    art_dir.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(art_dir, 0o700)
    except OSError:
        pass
    dest = art_dir / base
    if dest.exists():
        stem = base[: -(len(ext) + 1)] if ext else base
        base = f"{stem}_{uuid.uuid4().hex[:6]}.{ext}"
        dest = art_dir / base
    dest.write_bytes(raw)
    try:
        os.chmod(dest, 0o600)
    except OSError:
        pass
    mime = _ARTIFACT_MIME.get(ext, "application/octet-stream")
    return {
        "status": "retrieved",
        "filename": base,
        "url": f"{API_PREFIX}/artifacts/{campaign_id}/{base}",
        "content_type": mime,
        "is_image": mime.startswith("image/"),
        "bytes": len(raw),
        "source_path": path,
    }


# ---------------------------------------------------------------------------
# Exfiltration loot — structured, de-duplicated sensitive items parsed from the
# evidence agents recorded (emails / credentials / secrets / hashes / URLs /
# hosts / files). Read-only projection over the findings store; it lets the
# Evidence tab present exfiltration as categorized lists rather than raw blobs.
# ---------------------------------------------------------------------------
_LOOT_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,24}")
_LOOT_URL_RE = re.compile(r"https?://[^\s\\\"'<>)\]}]+")
_LOOT_IPV4_RE = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
_LOOT_AWS_RE = re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")
_LOOT_JWT_RE = re.compile(
    r"\beyJ[A-Za-z0-9_\-]{6,}\.[A-Za-z0-9_\-]{6,}\.[A-Za-z0-9_\-]{6,}")
_LOOT_PRIVKEY_RE = re.compile(r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----")
_LOOT_SECRET_RE = re.compile(
    r"(?i)\b(?:api[_-]?key|apikey|secret|access[_-]?token|auth[_-]?token|"
    r"client[_-]?secret|bearer|token)\b\s*[:=]\s*[\"']?([A-Za-z0-9._\-]{12,120})")
_LOOT_BCRYPT_RE = re.compile(r"\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}")
_LOOT_SHA256_RE = re.compile(r"\b[a-fA-F0-9]{64}\b")
_LOOT_UNIXCRYPT_RE = re.compile(r"\$(?:1|5|6)\$[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{20,}")
_LOOT_HASH_LABELED_RE = re.compile(
    r"(?i)\b(?:ntlm|nthash|nt|lm|md5|sha1|sha-?256|passwordhash|passwdhash|hash)"
    r"\b\s*[:=]\s*\\?[\"']?([a-fA-F0-9]{32,128})\b")
_LOOT_CRED_PAIR_RE = re.compile(
    r"(?i)\b(?:user(?:name)?|login|email|account)\b\s*[:=]\s*[\"']?([^\s\"',;]{2,64})"
    r"[\"']?[\s,;/|]+(?:pass(?:word|wd)?|pwd|secret)\s*[:=]\s*[\"']?([^\s\"',;]{2,64})")
_LOOT_PASS_RE = re.compile(
    r"(?i)\b(?:password|passwd|pwd)\b\s*[:=]\s*[\"']?([^\s\"',;]{3,64})")
_LOOT_FILE_RE = re.compile(
    r"(?i)\b[\w./\\\-]{1,120}\.(?:apk|sql|sqlite|db|zip|tar|gz|tgz|bak|dump|pem|key|"
    r"env|pcap|csv|xlsx?|docx?|pdf|conf|cfg|ini|kdbx|ovpn|p12|pfx)\b")

_LOOT_REDACTION = {
    "redacted", "<redacted>", "none", "null", "n/a", "na", "unknown", "notcracked",
    "notprovided", "example", "changeme", "weak", "strong", "required", "policy",
    "reset", "hash", "hashed", "true", "false", "yes", "no", "password", "value",
    "empty", "unset", "cleartext", "plaintext",
}

# Ordered so the most sensitive loot leads the Evidence view.
_LOOT_CATEGORIES = [
    ("credentials", "Credentials"),
    ("emails", "Emails"),
    ("secrets", "Secrets & Tokens"),
    ("hashes", "Password Hashes"),
    ("files", "Files & Data"),
    ("urls", "URLs & Endpoints"),
    ("hosts", "Hosts & IPs"),
]


def _loot_is_redacted(value: str) -> bool:
    s = value.strip().strip("\"'`").strip().lower()
    # RAW-dashboard policy: legacy placeholders are still evidence of a field;
    # keep them visible. Only drop benign object words / empty values so the
    # Evidence view does not hide an actual recorded value.
    if s in {"redacted", "<redacted>", "[redacted]", "***", "\u2022\u2022\u2022"}:
        return False
    return (len(s) < 2 or s in _LOOT_REDACTION
            or re.fullmatch(r"[*x\u2022.\-_]{2,}", s) is not None)


def _link_file_loot(
    campaign_id: str, items: List[Dict[str, str]]
) -> List[Dict[str, Any]]:
    """Cross-link 'Files & Data' loot (the in-container path an agent recorded)
    to a saved artifact with the SAME basename, so the Evidence tab can view or
    download the actual bytes instead of only showing the path. Items without a
    saved artifact keep only the path (offer 'Retrieve from container' in the
    UI). Never reads the container here — purely a filename join over the store."""
    index: Dict[str, Dict[str, Any]] = {}
    art_dir = store.ARTIFACTS_DIR / campaign_id
    if art_dir.is_dir():
        for p in sorted(art_dir.iterdir(), key=lambda x: x.name):
            if not p.is_file():
                continue
            try:
                size = p.stat().st_size
            except OSError:
                size = 0
            ext = p.suffix.lower().lstrip(".")
            mime = _ARTIFACT_MIME.get(ext, "application/octet-stream")
            index.setdefault(p.name.lower(), {
                "filename": p.name,
                "url": f"{API_PREFIX}/artifacts/{campaign_id}/{p.name}",
                "content_type": mime,
                "is_image": mime.startswith("image/"),
                "bytes": size,
            })
    findings_by_id = {
        str(v.get("id")): v for v in store.load_vulnerabilities(campaign_id)
    }
    out: List[Dict[str, Any]] = []
    for it in items:
        rec: Dict[str, Any] = dict(it)
        raw = str(it.get("value", ""))
        rec["path"] = raw
        base = raw.rstrip("/").split("/")[-1].split("?")[0].strip()
        meta = index.get(base.lower())
        if meta:
            rec.update(meta)
        else:
            # No saved artifact — surface where the file lives on the TARGET (if the
            # finding recorded a URL / endpoint) so the UI can fetch or link it.
            f = findings_by_id.get(str(it.get("finding_id") or ""))
            su = _source_url_for_file(f, base) if f else ""
            if su:
                rec["source_url"] = su
        out.append(rec)
    return out


def _extract_loot(campaign_id: str) -> Dict[str, Any]:
    """Parse a campaign's evidence into categorized, de-duplicated loot items."""
    buckets: Dict[str, Dict[str, Dict[str, str]]] = {c: {} for c, _ in _LOOT_CATEGORIES}

    def add(category: str, value: str, finding: Dict[str, Any]) -> None:
        value = value.strip().strip("\"'`").strip()
        # Trim trailing punctuation that regexes commonly over-capture from prose
        # (does not apply to credential/secret values, which may end in symbols).
        if category in ("urls", "hosts", "emails", "files"):
            value = value.rstrip(".,;:!?)]}>\"'")
        else:
            value = value.rstrip(",;")
        if not value:
            return
        value = value[:200]
        key = f"{category}:{value.lower()}"
        b = buckets[category]
        if key not in b and len(b) < 500:
            b[key] = {
                "value": value,
                "finding_id": str(finding.get("id") or ""),
                "finding_title": str(finding.get("title") or ""),
                "severity": str(finding.get("severity") or ""),
            }

    for f in store.load_vulnerabilities(campaign_id):
        ev = f.get("evidence") if isinstance(f.get("evidence"), dict) else {}
        parts: List[str] = []
        for src in (
            f.get("evidence_extracted_data"), ev.get("extracted_data"),
            f.get("evidence_explanation"), ev.get("explanation"),
            f.get("evidence_logs"), ev.get("logs"),
            f.get("raw_response"), ev.get("raw_response"),
        ):
            if isinstance(src, list):
                src = "\n".join(str(x) for x in src)
            if src:
                parts.append(str(src)[:20000])
        blob = "\n".join(parts)
        if not blob:
            continue
        # Stored evidence often carries literal escape sequences (\n, \t) rather
        # than real whitespace; normalize them so value regexes terminate.
        blob = (blob.replace("\\r\\n", "\n").replace("\\n", "\n")
                    .replace("\\t", " ").replace("\\r", "\n"))

        for m in _LOOT_CRED_PAIR_RE.finditer(blob):
            user, pw = m.group(1), m.group(2)
            if not _loot_is_redacted(pw) and user.lower() != pw.lower():
                add("credentials", f"{user} : {pw}", f)
        for m in _LOOT_PASS_RE.finditer(blob):
            if not _loot_is_redacted(m.group(1)):
                add("credentials", f"password: {m.group(1)}", f)
        for m in _LOOT_EMAIL_RE.finditer(blob):
            add("emails", m.group(0), f)
        for m in _LOOT_AWS_RE.finditer(blob):
            add("secrets", m.group(0), f)
        for m in _LOOT_JWT_RE.finditer(blob):
            tok = m.group(0)
            add("secrets", tok if len(tok) <= 96 else tok[:96] + "\u2026", f)
        if _LOOT_PRIVKEY_RE.search(blob):
            add("secrets", "PRIVATE KEY block", f)
        for m in _LOOT_SECRET_RE.finditer(blob):
            if not _loot_is_redacted(m.group(1)):
                add("secrets", m.group(1), f)
        for m in _LOOT_BCRYPT_RE.finditer(blob):
            add("hashes", m.group(0), f)
        for m in _LOOT_UNIXCRYPT_RE.finditer(blob):
            add("hashes", m.group(0), f)
        for m in _LOOT_HASH_LABELED_RE.finditer(blob):
            add("hashes", m.group(1), f)
        # Raw SHA-256 hashes are credential material and the dashboard is the
        # raw evidence plane; surface them even without a "hash:" label so the
        # Evidence tab matches the finding/report.
        for m in _LOOT_SHA256_RE.finditer(blob):
            add("hashes", m.group(0), f)
        for m in _LOOT_FILE_RE.finditer(blob):
            add("files", m.group(0), f)
        for m in _LOOT_URL_RE.finditer(blob):
            add("urls", m.group(0), f)
        for m in _LOOT_IPV4_RE.finditer(blob):
            add("hosts", m.group(0), f)

    categories: List[Dict[str, Any]] = []
    for cat, label in _LOOT_CATEGORIES:
        items = list(buckets[cat].values())
        if cat == "files" and items:
            items = _link_file_loot(campaign_id, items)
        if items:
            categories.append({"category": cat, "label": label,
                               "count": len(items), "items": items})
    return {"categories": categories, "total": sum(c["count"] for c in categories)}


@app.get(f"{API_PREFIX}/campaigns/{{campaign_id}}/loot")
def get_campaign_loot(campaign_id: str) -> Dict[str, Any]:
    """Structured exfiltration loot (emails / credentials / secrets / hashes /
    files / URLs / hosts) parsed from the campaign's evidence. Read-only."""
    if not store.load_campaign(campaign_id):
        raise HTTPException(status_code=404, detail="Campaign not found")
    return _extract_loot(campaign_id)


@app.get(f"{API_PREFIX}/campaigns/{{campaign_id}}/access")
def get_campaign_access(campaign_id: str) -> List[Dict[str, Any]]:
    """Read-only view of the campaign's compromise-state store — the footholds
    (tokens / credentials / shells / hosts / keys) agents OBTAINED and chained
    from. This is the 'keys to the kingdom' evidence: what actually worked, what
    it grants, and how far it reached. Cross-linked to the proving finding."""
    if not store.load_campaign(campaign_id):
        raise HTTPException(status_code=404, detail="Campaign not found")
    items = store.load_access(campaign_id)
    title_by_vid = {
        str(v.get("id")): (str(v.get("title") or ""), str(v.get("severity") or ""))
        for v in store.load_vulnerabilities(campaign_id)
    }
    # Most-privileged footholds lead the view (root/system > admin > the rest).
    _priv_rank = {"root": 0, "system": 0, "domain admin": 0, "domain_admin": 0,
                  "administrator": 1, "admin": 1, "superuser": 1}
    out: List[Dict[str, Any]] = []
    for a in items:
        fids = [f for f in (a.get("finding_ids") or []) if f]
        ft, fsev = "", ""
        for fid in fids:
            if fid in title_by_vid:
                ft, fsev = title_by_vid[fid]
                break
        out.append({
            "id": str(a.get("id", "")),
            "kind": str(a.get("kind", "")),
            "value": str(a.get("value", "")),
            "obtained_from": str(a.get("obtained_from", "")),
            "scope": str(a.get("scope", "")),
            "usable_for": str(a.get("usable_for", "")),
            "privilege": str(a.get("privilege", "")),
            "times_seen": int(a.get("times_seen", 1) or 1),
            "updated_at": str(a.get("updated_at", a.get("created_at", ""))),
            "finding_id": fids[0] if fids else "",
            "finding_title": ft,
            "severity": fsev,
        })
    out.sort(key=lambda a: str(a["updated_at"]), reverse=True)
    out.sort(key=lambda a: _priv_rank.get(str(a["privilege"]).strip().lower(), 5))
    return out


_EXPLOIT_STATUSES = {"confirmed", "exploited", "post_exploited", "cleaned_up"}


def _extract_commands(campaign_id: str) -> List[Dict[str, Any]]:
    """Derive the executed commands / scripts (with a short output preview) from
    the campaign's findings — the reproducible proof steps an agent actually ran.
    De-duplicated by normalized command; a command that produced output OR backs
    a >=confirmed finding is flagged ran_ok."""
    seen: Dict[str, Dict[str, Any]] = {}
    order = 0
    for v in store.load_vulnerabilities(campaign_id):
        ev = v.get("evidence") if isinstance(v.get("evidence"), dict) else {}
        cmds = v.get("evidence_commands") or ev.get("commands") or []
        if isinstance(cmds, str):
            cmds = [cmds]
        logs = v.get("evidence_logs") or ev.get("logs") or ""
        if isinstance(logs, list):
            logs = "\n".join(str(x) for x in logs)
        logs = str(logs)
        status = str(v.get("status") or "").strip().lower()
        ran_ok = bool(logs.strip()) or status in _EXPLOIT_STATUSES
        for c in cmds if isinstance(cmds, list) else []:
            cmd = str(c).strip()
            if len(cmd) < 3:
                continue
            key = re.sub(r"\s+", " ", cmd.lower())[:400]
            if key in seen:
                continue
            order += 1
            seen[key] = {
                "command": cmd[:2000],
                "output": logs.strip()[:400],
                "ran_ok": ran_ok,
                "finding_id": str(v.get("id") or ""),
                "finding_title": str(v.get("title") or ""),
                "severity": str(v.get("severity") or ""),
                "status": status,
                "_order": order,
            }
    out = sorted(seen.values(), key=lambda x: x["_order"])
    for o in out:
        o.pop("_order", None)
    return out


@app.get(f"{API_PREFIX}/campaigns/{{campaign_id}}/commands")
def get_campaign_commands(campaign_id: str) -> List[Dict[str, Any]]:
    """The executed commands / scripts that backed the campaign's findings — the
    reproducible proof steps agents ran, de-duplicated and cross-linked to their
    finding. Read-only projection over the findings' evidence."""
    if not store.load_campaign(campaign_id):
        raise HTTPException(status_code=404, detail="Campaign not found")
    return _extract_commands(campaign_id)


@app.get(f"{API_PREFIX}/campaigns/{{campaign_id}}/stream")
async def stream_campaign(campaign_id: str, request: Request) -> StreamingResponse:
    """
    Server-Sent Events stream of new findings + infra nodes for a campaign.

    Polls the campaign's JSON files and emits a diff whenever new items appear.
    Read-only: never writes to the campaign files.
    """
    if not store.load_campaign(campaign_id):
        raise HTTPException(status_code=404, detail="Campaign not found")

    async def event_generator():
        seen_vuln_ids: set = set()
        seen_node_ids: set = set()
        last_status: Optional[str] = None
        # Prime the seen-sets so we only stream *new* items after connect.
        for v in store.load_vulnerabilities(campaign_id):
            if v.get("id"):
                seen_vuln_ids.add(v["id"])
        for n in store.load_infrastructure(campaign_id):
            if n.get("id"):
                seen_node_ids.add(n["id"])

        yield _sse("connected", {"campaign_id": campaign_id})

        while True:
            if await request.is_disconnected():
                break

            # New findings
            for v in store.load_vulnerabilities(campaign_id):
                vid = v.get("id")
                if vid and vid not in seen_vuln_ids:
                    seen_vuln_ids.add(vid)
                    yield _sse("finding", v)

            # New infra nodes
            for n in store.load_infrastructure(campaign_id):
                nid = n.get("id")
                if nid and nid not in seen_node_ids:
                    seen_node_ids.add(nid)
                    yield _sse("infra_node", n)

            # Status change
            c = store.load_campaign(campaign_id)
            if c:
                status = _campaign_status(c.get("status"))
                if status != last_status:
                    last_status = status
                    yield _sse("status_update", _shape_campaign(c))
                    if status in {"completed", "failed", "partial", "stopped"}:
                        yield _sse("done", {"status": status})
                        break

            await _wait_for_change(_campaign_watch_paths(), timeout=1.0)

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )


def _campaign_watch_paths() -> List[str]:
    """Existing data directories worth watching for live diffs."""
    dirs = [
        store.VULNERABILITIES_DIR,
        store.INFRASTRUCTURE_DIR,
        store.CAMPAIGNS_DIR,
    ]
    return [str(d) for d in dirs if d.exists()]


async def _wait_for_change(watch_paths: List[str], timeout: float = 1.0) -> None:
    """
    Block until a watched path changes or ``timeout`` elapses.

    Uses watchfiles for low-latency wake-ups when available, otherwise falls
    back to a plain sleep (polling). Either way the caller re-scans afterwards,
    so correctness never depends on watchfiles being present.
    """
    if not _HAS_WATCHFILES or not watch_paths:
        await asyncio.sleep(timeout)
        return

    agen = awatch(*watch_paths, recursive=False)
    try:
        await asyncio.wait_for(agen.__anext__(), timeout=timeout)
    except (asyncio.TimeoutError, StopAsyncIteration):
        pass
    except Exception:  # pragma: no cover - watcher hiccup, degrade to next loop
        await asyncio.sleep(timeout)
    finally:
        await agen.aclose()


def _sse(event: str, data: Any) -> str:
    return f"event: {event}\ndata: {json.dumps(data, ensure_ascii=False)}\n\n"


# ---------------------------------------------------------------------------
# Terminal output stream (WebSocket)
# ---------------------------------------------------------------------------

@app.websocket(f"{API_PREFIX}/campaigns/{{campaign_id}}/terminal")
async def terminal_stream(ws: WebSocket, campaign_id: str) -> None:
    """
    Stream raw tool output for a campaign over a WebSocket.

    Tails ``data/logs/<campaign_id>.log`` (written by the running session) and
    forwards new content to the browser terminal. Strictly read-only: the API
    never writes to the log. Messages are JSON envelopes:

        {"type": "status", "message": str}   connection / waiting notices
        {"type": "output", "data": str}      a chunk of raw tool output
        {"type": "done",   "status": str}    campaign finished, stream ends
        {"type": "error",  "message": str}   unrecoverable problem
    """
    await ws.accept()

    if not _token_valid(ws.query_params.get("token")):
        await ws.send_json({"type": "error", "message": "Authentication required"})
        await ws.close()
        return

    campaign = store.load_campaign(campaign_id)
    if not campaign:
        await ws.send_json({"type": "error", "message": "Campaign not found"})
        await ws.close()
        return

    await ws.send_json({"type": "status", "message": "connected"})

    try:
        await _follow_campaign_log(ws, campaign_id)
    except WebSocketDisconnect:
        return
    except Exception:  # pragma: no cover - never leak a stack trace to the socket
        try:
            await ws.send_json({"type": "error", "message": "stream error"})
            await ws.close()
        except Exception:
            pass


def _detokenize_for_user(text: str) -> str:
    """Restore redaction tokens ONLY for the authenticated operator UI.

    Provider egress stays tokenized by the gateways. Dashboard/terminal users are
    the raw-evidence plane and must see the real value; otherwise a model's
    `__BTNG_SEC_*__` tool call is mistaken for the actual data.
    """
    if not isinstance(text, str) or "__BTNG_SEC_" not in text:
        return text
    try:
        from api.redaction import detokenize_text
        return detokenize_text(text)
    except Exception:
        return text


async def _follow_campaign_log(ws: WebSocket, campaign_id: str) -> None:
    """Wait for the log file to exist, then tail it until the campaign ends."""
    log_path = None
    waited = 0.0
    while log_path is None:
        campaign = store.load_campaign(campaign_id) or {}
        log_path = store.session_log_path(campaign)
        if log_path:
            break

        status = _campaign_status(campaign.get("status"))
        if status in {"completed", "failed", "partial", "stopped"}:
            await ws.send_json(
                {
                    "type": "status",
                    "message": f"No terminal log captured for this campaign ({status}).",
                }
            )
            await ws.send_json({"type": "done", "status": status})
            await ws.close()
            return

        await ws.send_json({"type": "status", "message": "Waiting for tool output…"})
        if await _sleep_or_disconnect(ws, 1.0):
            return  # client went away
        waited += 1.0
        if waited > 600:  # give up after 10 minutes with no log
            await ws.send_json(
                {"type": "status", "message": "Timed out waiting for tool output."}
            )
            await ws.close()
            return

    with open(log_path, "r", encoding="utf-8", errors="replace") as fh:
        # If we are tailing a launch_<id>.log, we can detect end-of-run from the
        # spawned process exiting — even when the agent never calls
        # dashboard_finalize_campaign (so status stays "live").
        m = re.match(r"^launch_([a-f0-9]{16})\.log$", log_path.name)
        launch_id = m.group(1) if m else None

        while True:
            # Read whole lines so a redaction token cannot be split across frames.
            chunk = fh.readline()
            if chunk:
                await ws.send_json({"type": "output", "data": _detokenize_for_user(chunk)})
                continue

            campaign = store.load_campaign(campaign_id) or {}
            status = _campaign_status(campaign.get("status"))
            done_status = status

            proc_done = False
            if launch_id:
                proc = _LAUNCH_PROCS.get(launch_id)
                if proc is not None and proc.poll() is not None:
                    proc_done = True
                    done_status = "completed" if proc.returncode in (0, None) else "failed"

            if status in {"completed", "failed", "partial", "stopped"} or proc_done:
                # Drain any final bytes before closing.
                tail = fh.read()
                if tail:
                    await ws.send_json({"type": "output", "data": _detokenize_for_user(tail)})
                if proc_done and launch_id:
                    if _reap_or_fallback(launch_id, done_status) == "respawned":
                        continue  # fallback model running — keep streaming same log
                    _LAUNCH_PROCS.pop(launch_id, None)
                await ws.send_json({"type": "done", "status": done_status})
                break

            if await _sleep_or_disconnect(ws, 0.6):
                return

    await ws.close()


async def _sleep_or_disconnect(ws: WebSocket, timeout: float) -> bool:
    """
    Idle for ``timeout`` seconds while remaining responsive to a client close.

    Returns True if the client disconnected (caller should stop), else False.
    """
    try:
        await asyncio.wait_for(ws.receive_text(), timeout=timeout)
        return False
    except asyncio.TimeoutError:
        return False
    except WebSocketDisconnect:
        return True


# ---------------------------------------------------------------------------
# Launch output stream (WebSocket)
# ---------------------------------------------------------------------------

@app.websocket(f"{API_PREFIX}/launch/{{launch_id}}/terminal")
async def launch_terminal(ws: WebSocket, launch_id: str) -> None:
    """
    Stream the live stdout/stderr of a launched pentest over a WebSocket.

    Tails ``data/logs/launch_<launch_id>.log`` (written by POST /launch) until
    the spawned process exits. Uses the same JSON envelope vocabulary as the
    campaign terminal stream.
    """
    await ws.accept()

    if not _token_valid(ws.query_params.get("token")):
        await ws.send_json({"type": "error", "message": "Authentication required"})
        await ws.close()
        return

    if not _LAUNCH_ID_RE.match(launch_id):
        await ws.send_json({"type": "error", "message": "Invalid launch id"})
        await ws.close()
        return

    await ws.send_json({"type": "status", "message": "connected"})

    try:
        await _follow_launch_log(ws, launch_id)
    except WebSocketDisconnect:
        return
    except Exception:  # pragma: no cover - never leak a stack trace to the socket
        try:
            await ws.send_json({"type": "error", "message": "stream error"})
            await ws.close()
        except Exception:
            pass


async def _follow_launch_log(ws: WebSocket, launch_id: str) -> None:
    """Wait for the launch log to appear, then tail it until the process exits."""
    log_path = _launch_log_path(launch_id)

    waited = 0.0
    while not log_path.exists():
        await ws.send_json({"type": "status", "message": "Starting launch…"})
        if await _sleep_or_disconnect(ws, 0.5):
            return
        waited += 0.5
        if waited > 30:
            await ws.send_json(
                {"type": "status", "message": "No launch output was captured."}
            )
            await ws.send_json({"type": "done", "status": "unknown"})
            await ws.close()
            return

    with open(log_path, "r", encoding="utf-8", errors="replace") as fh:
        while True:
            chunk = fh.readline()
            if chunk:
                await ws.send_json({"type": "output", "data": _detokenize_for_user(chunk)})
                continue

            proc = _LAUNCH_PROCS.get(launch_id)
            finished = proc is None or proc.poll() is not None
            if finished:
                tail = fh.read()
                if tail:
                    await ws.send_json({"type": "output", "data": _detokenize_for_user(tail)})
                rc = proc.returncode if proc else None
                status = "completed" if rc in (0, None) else "failed"
                if _reap_or_fallback(launch_id, status) == "respawned":
                    continue  # fallback model running — keep tailing same log
                await ws.send_json({"type": "done", "status": status})
                _LAUNCH_PROCS.pop(launch_id, None)
                break

            if await _sleep_or_disconnect(ws, 0.6):
                return

    await ws.close()



# ---------------------------------------------------------------------------
# Findings (global)
# ---------------------------------------------------------------------------

@app.get(f"{API_PREFIX}/findings")
def get_findings(
    campaign_id: Optional[str] = None,
    severity: Optional[str] = None,
    status: Optional[str] = None,
    category: Optional[str] = None,
    agent: Optional[str] = None,
    limit: int = Query(default=100, ge=1, le=1000),
    offset: int = Query(default=0, ge=0),
) -> Dict[str, Any]:
    if campaign_id:
        vulns = store.load_vulnerabilities(campaign_id)
    else:
        vulns = store.load_all_vulnerabilities()

    vulns = _filter_vulns(vulns, severity, status, category, agent)
    vulns = _sort_vulns(vulns)
    total = len(vulns)
    page = [_shape_finding(v) for v in vulns[offset: offset + limit]]
    return {"items": page, "total": total, "limit": limit, "offset": offset}


# NOTE: must be registered BEFORE /findings/{vuln_id} or FastAPI matches
# "summary" as a vuln id and 404s.
@app.get(f"{API_PREFIX}/findings/summary")
def get_findings_summary(campaign_id: Optional[str] = None) -> Dict[str, Any]:
    if campaign_id:
        vulns = store.load_vulnerabilities(campaign_id)
    else:
        vulns = store.load_all_vulnerabilities()
    return _summarize_findings(vulns)


@app.get(f"{API_PREFIX}/findings/{{vuln_id}}")
def get_finding(vuln_id: str) -> Dict[str, Any]:
    v = store.load_vulnerability(vuln_id)
    if not v:
        raise HTTPException(status_code=404, detail="Finding not found")
    return _shape_finding(v)


# ---------------------------------------------------------------------------
# Reports
# ---------------------------------------------------------------------------

@app.get(f"{API_PREFIX}/reports")
def get_reports() -> List[Dict[str, Any]]:
    out = []
    for name in store.list_reports():
        path = store.REPORTS_DIR / name
        try:
            stat = path.stat()
            out.append({
                "filename": name,
                "size_bytes": stat.st_size,
                "created_at": _iso_from_mtime(stat.st_mtime),
            })
        except OSError:
            continue
    out.sort(key=lambda r: r["created_at"], reverse=True)
    return out


@app.get(f"{API_PREFIX}/reports/{{filename}}")
def get_report(filename: str) -> Dict[str, Any]:
    if not _SAFE_FILENAME.match(filename):
        raise HTTPException(status_code=400, detail="Invalid report filename")
    content = store.load_report_content(filename)
    if content is None:
        raise HTTPException(status_code=404, detail="Report not found")
    path = store.REPORTS_DIR / filename
    created_at = ""
    try:
        created_at = _iso_from_mtime(path.stat().st_mtime)
    except OSError:
        pass
    return {"filename": filename, "content": content, "created_at": created_at}


def _iso_from_mtime(mtime: float) -> str:
    from datetime import datetime, timezone
    return datetime.fromtimestamp(mtime, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# ---------------------------------------------------------------------------
# Settings — read-only capability catalog (MCP tools, agents, skills)
# ---------------------------------------------------------------------------
# DATA_DIR is .../mcp/data, so the project root is two levels up.
_PROJECT_ROOT = store.DATA_DIR.parent.parent
_OPENCODE_JSON = _PROJECT_ROOT / "batitong-settings" / "opencode.json"
_AGENTS_DIR = _PROJECT_ROOT / "batitong-settings" / "agents"
_SKILLS_DIR = _PROJECT_ROOT / "batitong-settings" / "skills"
_WORKFLOWS_DIR = _PROJECT_ROOT / "workflows"
_MCP_SERVER_PY = _PROJECT_ROOT / "mcp" / "src" / "server.py"
_SKILL_EXCLUDE = {"__init__", "base", "TEMPLATE", "list_workflows"}


def _read_opencode_json() -> Dict[str, Any]:
    try:
        return json.loads(_OPENCODE_JSON.read_text(encoding="utf-8"))
    except Exception:
        return {}


def _parse_frontmatter(text: str) -> Dict[str, str]:
    """Parse a leading `--- ... ---` frontmatter block (flat keys). Delegates to the
    SINGLE shared parser in live_push so the web-api skill/agent reader and the skill
    capability registry can never drift on frontmatter interpretation. (Both callers
    wrap this in try/except, so a degenerate import failure degrades gracefully.)"""
    from api import live_push
    return live_push._parse_flat_frontmatter(text)


def _read_mcp_servers() -> List[Dict[str, Any]]:
    cfg = _read_opencode_json()
    servers = cfg.get("mcp", {}) if isinstance(cfg, dict) else {}
    out: List[Dict[str, Any]] = []
    for name, spec in servers.items():
        if not isinstance(spec, dict):
            continue
        cmd = spec.get("command", [])
        out.append({
            "name": name,
            "type": spec.get("type", ""),
            "command": " ".join(cmd) if isinstance(cmd, list) else str(cmd),
            "enabled": bool(spec.get("enabled", True)),
        })
    out.sort(key=lambda s: s["name"])
    return out


def _read_mcp_tools() -> List[Dict[str, Any]]:
    """Statically introspect @mcp.tool() functions from the MCP server source."""
    import ast
    out: List[Dict[str, Any]] = []
    try:
        tree = ast.parse(_MCP_SERVER_PY.read_text(encoding="utf-8"))
    except Exception:
        return out
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        is_tool = False
        for dec in node.decorator_list:
            target = dec.func if isinstance(dec, ast.Call) else dec
            if isinstance(target, ast.Attribute) and target.attr == "tool":
                is_tool = True
                break
        if not is_tool:
            continue
        doc = (ast.get_docstring(node) or "").strip()
        summary = doc.split("\n\n")[0].replace("\n", " ").strip()
        out.append({"name": node.name, "description": summary[:280]})
    out.sort(key=lambda t: t["name"])
    return out


def _read_agents() -> List[Dict[str, Any]]:
    cfg = _read_opencode_json()
    agents = cfg.get("agent", {}) if isinstance(cfg, dict) else {}
    enabled_mcp = [
        str(k) for k, v in ((cfg.get("mcp") or {}) if isinstance(cfg, dict) else {}).items()
        if isinstance(v, dict) and bool(v.get("enabled", True))
    ]
    out: List[Dict[str, Any]] = []
    for name, spec in agents.items():
        if not isinstance(spec, dict) or name == "title" or spec.get("disable") is True:
            continue
        raw_prompt = str(spec.get("prompt_file") or "")
        if not raw_prompt:
            p_field = str(spec.get("prompt") or "").strip()
            if p_field.startswith("{file:") and p_field.endswith("}"):
                raw_prompt = p_field[len("{file:"):-1]
        fname = Path(raw_prompt).name if raw_prompt else f"{name}.md"
        meta: Dict[str, str] = {}
        fpath = _AGENTS_DIR / fname
        if fname and fpath.exists():
            try:
                meta = _parse_frontmatter(fpath.read_text(encoding="utf-8"))
            except Exception:
                meta = {}
        mode_val = str(spec.get("mode") or "").strip().lower()
        if spec.get("primary") or mode_val == "primary":
            role = "primary"
        elif spec.get("secondary") or mode_val in ("subagent", "secondary"):
            role = "secondary"
        else:
            role = ""
        if isinstance(spec.get("mcp"), list):
            agent_mcp = [str(x) for x in spec["mcp"]]
        else:
            tools_cfg = spec.get("tools") if isinstance(spec.get("tools"), dict) else {}
            if name == "oracle" or tools_cfg.get("batitong_*") is False or tools_cfg.get("*") is False:
                agent_mcp = []
            else:
                agent_mcp = list(enabled_mcp)
        out.append({
            "name": name,
            "model": spec.get("model", ""),
            "role": role,
            "mcp": agent_mcp,
            "description": meta.get("description", ""),
            "file": fname,
        })
    out.sort(key=lambda a: (a["role"] != "primary", a["name"]))
    return out


def _read_skills() -> List[Dict[str, Any]]:
    """List the SKILL.md skills (name + description parsed from frontmatter)."""
    out: List[Dict[str, Any]] = []
    if not _SKILLS_DIR.exists():
        return out
    for path in sorted(_SKILLS_DIR.glob("*/SKILL.md")):
        name = path.parent.name
        desc = ""
        synthesized = False
        learned = False
        try:
            content = path.read_text(encoding="utf-8")
            meta = _parse_frontmatter(content)
            name = (meta.get("name") or name).strip()
            desc = (meta.get("description") or "").strip()
            # Auto-synthesized whole skill, or an existing skill enriched with an
            # evidence-backed field-learned region (the self-improvement loop).
            synthesized = (
                str(meta.get("synthesized", "")).strip().lower() == "true"
                or str(meta.get("source", "")).strip().lower() == "batitong-auto"
            )
            learned = synthesized or ("batitong:auto-learned" in content)
        except Exception:
            pass
        out.append({
            "name": name, "title": name, "description": desc[:400],
            "synthesized": synthesized, "learned": learned,
        })
    out.sort(key=lambda s: s["name"])
    return out


@app.get(f"{API_PREFIX}/settings/capabilities")
def get_capabilities() -> Dict[str, Any]:
    """Read-only catalog of connected MCP servers/tools, agents, and skills."""
    return {
        "mcp_servers": _read_mcp_servers(),
        "mcp_tools": _read_mcp_tools(),
        "agents": _read_agents(),
        "skills": _read_skills(),
    }


# ---------------------------------------------------------------------------
# Knowledge graph — a node/edge projection over the REAL capabilities of this
# deployment: the orchestrator core, the 3 engagement-mode orchestrators, every
# specialist agent, every SKILL.md skill, the batitong MCP toolbox + its tools,
# any extra MCP servers (e.g. Burp), and the self-improvement LESSONS store — the
# knowledge the platform mines from its own runs (the loopback). Powers the
# Mission Control knowledge-graph visualization.
# ---------------------------------------------------------------------------

# Resolve a lesson category to the skill it reinforces via the SINGLE canonical map
# (live_push._canonical_vuln_category), so this can never drift from lesson synthesis /
# focus routing. (The old local _LESSON_SKILL_KEYWORDS table was a near-duplicate that
# had already drifted out of sync — removed.)
def _match_lesson_skill(category: str, skills_lc: "dict[str, str]") -> Optional[str]:
    """Resolve a lesson category to the skill id it reinforces (or None), via the one
    shared canonical-category map in live_push."""
    try:
        from api import live_push
        kw = live_push._canonical_vuln_category(category or "")
    except Exception:
        kw = None
    if not kw:
        return None
    pref = f"hunt-{kw}"
    if pref in skills_lc:
        return skills_lc[pref]
    for sid, name in skills_lc.items():
        if kw in sid:
            return name
    return None


def _build_knowledge_graph(detail: str = "aggregate") -> Dict[str, Any]:
    agents = _read_agents()
    skills = _read_skills()
    tools = _read_mcp_tools()
    servers = _read_mcp_servers()
    try:
        lessons = store.load_lessons()
    except Exception:
        lessons = []

    nodes: List[Dict[str, Any]] = []
    edges: List[Dict[str, Any]] = []
    skill_names = {s["name"] for s in skills}
    skills_lc = {s.lower(): s for s in skill_names}

    # core brain
    nodes.append({
        "id": "core:batitong", "type": "core", "label": "Batitong",
        "group": "core",
        "meta": {"description": "Autonomous offensive-security orchestrator brain"},
    })

    # batitong MCP hub + its tools
    hub_id = "mcp:batitong"
    nodes.append({
        "id": hub_id, "type": "mcp", "label": "Batitong MCP", "group": "mcp",
        "meta": {"description": f"{len(tools)} native MCP tools", "tools": len(tools)},
    })
    edges.append({"source": "core:batitong", "target": hub_id, "kind": "mcp"})
    for t in tools:
        tid = f"tool:{t['name']}"
        nodes.append({
            "id": tid, "type": "tool", "label": t["name"], "group": "tool",
            "meta": {"description": t.get("description", "")},
        })
        edges.append({"source": hub_id, "target": tid, "kind": "has-tool"})

    # extra MCP servers (e.g. Burp) as their own hubs
    extra_mcp_ids: "set[str]" = set()
    for srv in servers:
        if srv["name"] == "batitong":
            continue
        sid = f"mcp:{srv['name']}"
        extra_mcp_ids.add(sid)
        nodes.append({
            "id": sid, "type": "mcp", "label": srv["name"], "group": "mcp",
            "meta": {"enabled": bool(srv.get("enabled")), "transport": srv.get("type", "")},
        })
        edges.append({"source": "core:batitong", "target": sid, "kind": "mcp"})

    # skills
    for s in skills:
        nodes.append({
            "id": f"skill:{s['name']}", "type": "skill", "label": s["name"],
            "group": "skill", "meta": {
                "description": s.get("description", ""),
                "synthesized": bool(s.get("synthesized")),
                "learned": bool(s.get("learned")),
            },
        })

    # agents (modes + specialists) + their skill / MCP edges
    for a in agents:
        is_primary = a["role"] == "primary"
        aid = f"agent:{a['name']}"
        nodes.append({
            "id": aid, "type": "mode" if is_primary else "agent", "label": a["name"],
            "group": a["role"] or "specialist",
            "meta": {
                "description": a.get("description", ""),
                "model": a.get("model", ""), "file": a.get("file", ""),
                "role": a.get("role", ""),
            },
        })
        edges.append({
            "source": "core:batitong", "target": aid,
            "kind": "mode" if is_primary else "dispatch",
        })
        agent_mcp = a.get("mcp") or []
        if "batitong" in agent_mcp:
            edges.append({"source": aid, "target": hub_id, "kind": "uses-mcp"})
        for extra in agent_mcp:
            if f"mcp:{extra}" in extra_mcp_ids:
                edges.append({"source": aid, "target": f"mcp:{extra}", "kind": "uses-mcp"})

        # agent -> skills referenced in its .md body (the real wiring)
        fpath = _AGENTS_DIR / (a.get("file") or "")
        if not fpath.exists():
            continue
        try:
            body = fpath.read_text(encoding="utf-8")
        except OSError:
            continue
        for sname in skill_names:
            hyphenated = "-" in sname and len(sname) >= 6
            if f"`{sname}`" in body or (
                hyphenated
                and re.search(rf"(?<![\w-]){re.escape(sname)}(?![\w-])", body)
            ):
                edges.append({"source": aid, "target": f"skill:{sname}", "kind": "uses-skill"})

    # lessons (the loopback-learned knowledge) -> the skill they reinforce
    try:
        from api import live_push as _lp
        _alias_cat = _lp._alias_category
    except Exception:
        _alias_cat = lambda x: x  # noqa: E731
    scope_counts: Dict[str, int] = {}
    # LEARNED-KNOWLEDGE LEVEL-OF-DETAIL. Emitting one node per lesson makes the graph
    # grow O(lessons) and "explode" as the self-improvement loop compounds. By default
    # we AGGREGATE lessons into one "learned cluster" node per scope (O(scopes)) — the
    # graph analogue of Generative-Agents *reflection* (surface consolidated insight,
    # not every raw memory) + standard graph level-of-detail. detail='full' restores
    # one-node-per-lesson for drill-down; detail='none' hides learned nodes entirely.
    detail = (detail or "aggregate").strip().lower()
    if detail not in ("aggregate", "full", "none"):
        detail = "aggregate"
    lesson_cluster_count = 0
    if detail == "full":
        for lesson in lessons:
            lid = lesson.get("id")
            if not lid:
                continue
            scope = str(lesson.get("scope", "global")).lower()
            scope_counts[scope] = scope_counts.get(scope, 0) + 1
            # Canonical category (the stored, drift-collapsed class) drives the lesson->skill
            # edge; fall back to the legacy technique prefix only for pre-category lessons.
            category = _alias_cat(
                str(lesson.get("category") or "").strip()
                or str(lesson.get("technique", "")).split(" reached ")[0].strip())
            nodes.append({
                "id": f"lesson:{lid}", "type": "lesson",
                "label": str(lesson.get("title", "lesson"))[:70], "group": scope,
                "meta": {
                    "scope": scope,
                    "confidence": lesson.get("confidence", ""),
                    "occurrences": lesson.get("occurrences", 1),
                    "technique": category,
                    "source_agent": lesson.get("source_agent", ""),
                    "updated_at": lesson.get("updated_at", ""),
                },
            })
            target_skill = _match_lesson_skill(category, skills_lc)
            edges.append({
                "source": f"lesson:{lid}",
                "target": f"skill:{target_skill}" if target_skill else "core:batitong",
                "kind": "learned",
            })
    else:
        # Aggregate per scope (default). 'none' still tallies scope_counts for stats but
        # emits no learned nodes.
        agg: Dict[str, Dict[str, Any]] = {}
        for lesson in lessons:
            scope = str(lesson.get("scope", "global")).lower()
            scope_counts[scope] = scope_counts.get(scope, 0) + 1
            category = _alias_cat(
                str(lesson.get("category") or "").strip()
                or str(lesson.get("technique", "")).split(" reached ")[0].strip())
            a = agg.setdefault(scope, {"count": 0, "occ": 0, "validated": 0, "cats": {}})
            a["count"] += 1
            a["occ"] += int(lesson.get("occurrences", 1) or 1)
            if str(lesson.get("confidence")) == "validated":
                a["validated"] += 1
            if category:
                a["cats"][category] = a["cats"].get(category, 0) + 1
        if detail == "aggregate":
            for scope, a in sorted(agg.items()):
                top = sorted(a["cats"].items(), key=lambda kv: -kv[1])[:6]
                cid = f"learned:{scope}"
                lesson_cluster_count += 1
                nodes.append({
                    "id": cid, "type": "lesson",
                    "label": f"learned \u00b7 {scope} ({a['count']})", "group": scope,
                    "meta": {
                        "scope": scope, "aggregated": True,
                        "lesson_count": a["count"], "occurrences": a["occ"],
                        "validated": a["validated"],
                        "top_categories": [{"category": c, "count": n} for c, n in top],
                    },
                })
                edges.append({"source": cid, "target": "core:batitong", "kind": "learned"})
                for c, _n in top:
                    ts = _match_lesson_skill(c, skills_lc)
                    if ts:
                        edges.append({"source": cid, "target": f"skill:{ts}", "kind": "learned"})

    stats = {
        "modes": sum(1 for a in agents if a["role"] == "primary"),
        "agents": sum(1 for a in agents if a["role"] != "primary"),
        "skills": len(skills),
        "synthesized_skills": sum(1 for s in skills if s.get("synthesized")),
        "learned_skills": sum(1 for s in skills if s.get("learned")),
        "tools": len(tools),
        "mcp_servers": len(servers),
        "lessons": len(lessons),
        "lessons_validated": sum(1 for lz in lessons if lz.get("confidence") == "validated"),
        "lessons_by_scope": scope_counts,
        "lesson_detail": detail,
        "lesson_clusters": lesson_cluster_count,
        "nodes": len(nodes),
        "edges": len(edges),
    }
    return {"nodes": nodes, "edges": edges, "stats": stats}


@app.get(f"{API_PREFIX}/knowledge-graph")
def knowledge_graph(detail: str = "aggregate") -> Dict[str, Any]:
    """
    Node/edge knowledge graph over the deployment's agents, skills, MCP tools and
    self-improvement lessons. Read-only; recomputed per request from live files
    and the lessons store so newly-learned lessons appear automatically.

    ``detail`` controls learned-knowledge level-of-detail to keep the graph readable
    as the self-improvement loop compounds:
      - aggregate (default): one "learned cluster" node per scope  -> O(scopes)
      - full:                one node per lesson (drill-down)       -> O(lessons)
      - none:                capabilities only, no learned nodes
    """
    return _build_knowledge_graph(detail)


def _norm_focus_token(t: str) -> str:
    """Normalize a focus / lesson token for cross-vocabulary matching: lowercase,
    keep alphanumerics only, so 'source-leak' == 'sourceleak' and 'spring-boot' ==
    'springboot' line up between the frontend chip vocabulary and the lesson store."""
    return re.sub(r"[^a-z0-9]", "", str(t or "").lower())


@app.get(f"{API_PREFIX}/focus-intel")
def get_focus_intel(mode: str = "", surface: str = "") -> Dict[str, Any]:
    """Operator-facing projection of the self-improvement loop for the Launch form:
    which focus tokens have PAID OFF historically (validated-lesson occurrences) and
    which skills the platform FIELD-MATURED from its own runs. Lets the form badge
    high-yield chips and recommend learned focuses, so the learning is visible where
    the operator actually chooses. Global (per mode/surface); read-only; deterministic.
    """
    try:
        lessons = store.load_lessons()
    except Exception:
        lessons = []
    try:
        from api import live_push as _lp
        _canon_cat = _lp._lesson_canon_category
    except Exception:
        _canon_cat = lambda L: str(L.get("category") or "").strip().lower()  # noqa: E731

    # Aggregate VALIDATED lessons -> occurrences per canonical vuln CATEGORY (powers
    # ATTACK chips) and per tech/domain SCOPE (powers TECH chips). Global 'scope' is
    # cross-cutting, so it seeds neither axis directly. Category is drift-collapsed so
    # equivalent classes (misconfiguration == security-misconfiguration) merge.
    cat_yield: Dict[str, int] = {}
    scope_yield: Dict[str, int] = {}
    for lz in lessons:
        if str(lz.get("confidence")) != "validated":
            continue
        occ = int(lz.get("occurrences", 1) or 1)
        cat = str(_canon_cat(lz) or "").strip().lower()
        sc = str(lz.get("scope") or "").strip().lower()
        if cat:
            cat_yield[cat] = cat_yield.get(cat, 0) + occ
        if sc and sc != "global":
            scope_yield[sc] = scope_yield.get(sc, 0) + occ

    # One normalized token -> occurrences map for chip badging.
    yield_map: Dict[str, int] = {}
    for token, occ in list(cat_yield.items()) + list(scope_yield.items()):
        key = _norm_focus_token(token)
        if key:
            yield_map[key] = yield_map.get(key, 0) + occ

    # Field-matured skills (learned-* or hunt-* carrying an auto-learned region).
    try:
        matured = [s["name"] for s in _read_skills() if s.get("learned")]
    except Exception:
        matured = []
    matured_lc = {m.lower(): m for m in matured}

    def _skill_for(token: str) -> Optional[str]:
        t = token.lower()
        for cand in (f"hunt-{t}", f"learned-{t}"):
            if cand in matured_lc:
                return matured_lc[cand]
        norm = _norm_focus_token(token)
        for lc, name in matured_lc.items():
            if norm and norm in _norm_focus_token(lc):
                return name
        return None

    # Recommended: highest-yield categories + scopes, de-duped, annotated with the
    # axis (attack vs tech) and any matured skill that already backs the token.
    ranked: List[Dict[str, Any]] = []
    for token, occ in cat_yield.items():
        ranked.append({"token": token, "occurrences": occ, "kind": "attack",
                       "skill": _skill_for(token)})
    for token, occ in scope_yield.items():
        # Generic surface scopes ('web'/'api'/'mobile') are not actionable focus
        # recommendations (they only ever catch-all); keep them in `yield` for
        # badging but never surface them as a "learned focus" to pick.
        if token in ("web", "api", "mobile", "global"):
            continue
        ranked.append({"token": token, "occurrences": occ, "kind": "tech",
                       "skill": _skill_for(token)})
    ranked.sort(key=lambda r: -int(r["occurrences"]))
    seen: "set[str]" = set()
    recommended: List[Dict[str, Any]] = []
    for r in ranked:
        k = _norm_focus_token(str(r["token"]))
        if not k or k in seen:
            continue
        seen.add(k)
        recommended.append(r)
        if len(recommended) >= 16:
            break

    return {
        "mode": mode,
        "surface": surface,
        "yield": yield_map,
        "recommended": recommended,
        "matured_skills": matured,
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }


@app.get(f"{API_PREFIX}/capabilities")
def get_capabilities() -> Dict[str, Any]:
    """Skill-frontmatter-derived capability registry: the launch chips + focus aliases a
    skill SELF-REGISTERS, so the Launch form can render a NEW capability without a code
    edit (add the frontmatter block to one SKILL.md -> the chip appears). Additive to the
    built-in chip sets; read-only."""
    try:
        from api import live_push
        reg = live_push.capability_registry(skills_dir=_SKILLS_DIR)
    except Exception:
        reg = {"chips": [], "aliases": {}, "count": 0}
    return {
        "chips": reg.get("chips", []),
        "aliases": reg.get("aliases", {}),
        "count": reg.get("count", 0),
    }


# Fallback list if `opencode models` cannot be queried (network/exec failure).
# `opencode/big-pickle` is the primary zero-cost PGRS substrate (prompt-cached, 200k ctx).
_DEFAULT_MODELS = [
    "opencode/big-pickle",
    "opencode/deepseek-v4.1-flash-free",
    "opencode/mimo-v2.6-flash-free",
    "opencode/longcat-2.5-free",
]

_RETIRED_OR_BROKEN_MODELS = {
    "opencode/beam-free",
    "opencode/deepseek-v4-flash-free",
    "opencode/ling-3.0-flash-fin-free",
    "opencode/fledge-alpha-free",
}

_LAST_GOOD_ROSTER: "tuple[str, ...]" = tuple(_DEFAULT_MODELS)


@lru_cache(maxsize=1)
def _live_zen_free_models_cached(_bucket: int) -> "frozenset[str]":
    """Fetch live zero-cost model IDs from opencode.ai/zen/v1/models (cached ~5 min)
    so stale compiled-in v1.18.35 snapshot entries (e.g. fledge-alpha-free,
    ling-3.0-flash-fin-free) are filtered out automatically."""
    try:
        req = urllib.request.Request(
            "https://opencode.ai/zen/v1/models",
            headers={"User-Agent": "opencode/1.18.35"},
        )
        with urllib.request.urlopen(req, timeout=5) as resp:
            payload = json.loads(resp.read().decode("utf-8", errors="replace"))
        live = {
            f"opencode/{item['id']}"
            for item in (payload.get("data") or [])
            if isinstance(item, dict)
            and item.get("id")
            and float(((item.get("cost") or {}).get("text") or {}).get("input", {}).get("price", 0) or 0) == 0
        } - _RETIRED_OR_BROKEN_MODELS
        return frozenset(live)
    except Exception:
        return frozenset()


@lru_cache(maxsize=1)
def _list_opencode_models_cached(_bucket: int) -> "tuple[str, ...]":
    """Query `opencode models` inside the worker container (cached ~5 min) and filter
    retired/broken entries against the live Zen catalog when reachable."""
    global _LAST_GOOD_ROSTER
    live_zen = _live_zen_free_models_cached(_bucket)
    try:
        # --pure bypasses external OpenCode plugins. A plugin (including the
        # Phase 2B dispatch gate) makes `opencode models` hang in 1.18.35, which
        # would time out this roster query and hide same-provider peers such as
        # Deepseek/deepseek-flash from the fallback chain.
        result = subprocess.run(
            ["docker", "exec", _WORKER_CONTAINER, "opencode", "--pure", "models"],
            cwd=str(_REPO_ROOT), capture_output=True, text=True, timeout=20,
        )
        models: List[str] = []
        for ln in (result.stdout or "").splitlines():
            m = ln.strip()
            if "/" not in m or not _SAFE_MODEL.match(m) or m in _RETIRED_OR_BROKEN_MODELS:
                continue
            if m.startswith("opencode/") and live_zen and m not in live_zen:
                continue
            models.append(m)
        if live_zen and "opencode/big-pickle" in live_zen and "opencode/big-pickle" not in models:
            models.insert(0, "opencode/big-pickle")
        elif "opencode/big-pickle" in models:
            models = ["opencode/big-pickle"] + [x for x in models if x != "opencode/big-pickle"]
        roster = tuple(dict.fromkeys(models))
        if roster:
            _LAST_GOOD_ROSTER = roster
            return roster
        if live_zen:
            ordered = ["opencode/big-pickle"] if "opencode/big-pickle" in live_zen else []
            ordered += sorted(x for x in live_zen if x != "opencode/big-pickle")
            _LAST_GOOD_ROSTER = tuple(ordered)
            return _LAST_GOOD_ROSTER
        return _LAST_GOOD_ROSTER
    except (OSError, subprocess.SubprocessError):
        if live_zen:
            ordered = ["opencode/big-pickle"] if "opencode/big-pickle" in live_zen else []
            ordered += sorted(x for x in live_zen if x != "opencode/big-pickle")
            return tuple(ordered)
        return _LAST_GOOD_ROSTER


@app.get(f"{API_PREFIX}/models")
def get_models() -> Dict[str, Any]:
    """
    List the LLM models opencode can run, so the GUI can pick one per launch
    (e.g. a free model to dodge rate limits on the default). Includes the
    configured local/Ollama model when local mode is enabled.
    """
    models = list(_list_opencode_models_cached(int(time.time()) // 300))
    local_mode = os.getenv("OPENCODE_LOCAL_MODE", "false").lower() == "true"
    local_id = os.getenv("OPENCODE_LOCAL_PROVIDER_ID", "")
    local_model = os.getenv("OPENCODE_LOCAL_MODEL", "")
    local_combined = ""
    if local_mode and local_id and local_model:
        combined = f"{local_id}/{local_model}"
        if _SAFE_MODEL.match(combined):
            local_combined = combined
            if combined not in models:
                models.insert(0, combined)
    # Launch-Form API-key provider models -> "<providerId>/<model>".
    for prov in _load_providers():
        pid = str(prov.get("id", "")).strip()
        if not _SAFE_PROVIDER_ID.match(pid) or pid.lower() == "opencode":
            continue
        for mdl in (prov.get("models") or []):
            mid = f"{pid}/{str(mdl).strip()}"
            if _SAFE_MODEL.match(mid) and mid not in models:
                models.insert(0, mid)
    nocost = [m for m in models
              if not _needs_paid_credentials(m) and _SAFE_MODEL.match(m)]
    nocost_pref = [m for m in nocost if m not in _EXPLORE_SKIP] or nocost
    naive = (
        "opencode/big-pickle" if "opencode/big-pickle" in nocost_pref
        else (nocost_pref[0] if nocost_pref else (models[0] if models else "opencode/big-pickle"))
    )
    if local_combined:
        default_model = local_combined
    else:
        try:
            adaptive = _history_best_model([])
        except Exception:
            adaptive = None
        default_model = adaptive or naive
    return {"models": models, "default": default_model}


@app.get(f"{API_PREFIX}/model-routing")
def get_model_routing() -> Dict[str, Any]:
    """Expose the adaptive model-routing store: per tech-plane (+ 'global'), the
    models ranked by average result-quality earned across past campaigns. This is
    what drives automatic model selection for a re-assessed target."""
    try:
        from api import live_push
        scopes = live_push.get_model_stats()
    except Exception:
        scopes = {}
    # Mark, per scope, the model a NEW launch would actually be routed to: the
    # top-eff_score AVAILABLE no-cost model (mirrors _history_best_model), so the
    # dashboard star matches the real routing decision instead of a run-count guess.
    try:
        avail = set(_list_opencode_models_cached(int(time.time()) // 300))
    except Exception:
        avail = set()
    for rows in scopes.values():
        for r in rows:
            mdl = str(r.get("model") or "")
            if (mdl in avail and not _needs_paid_credentials(mdl)
                    and int(r.get("runs", 0)) >= 1):
                r["routed"] = True
                break
    return {"scopes": scopes, "min_runs_to_route": 2}


# ---------------------------------------------------------------------------
# Model providers (bring-your-own paid API: OpenRouter / OpenAI / DeepSeek / ...)
# ---------------------------------------------------------------------------

_PROVIDERS_FILE = _REPO_ROOT / "batitong-settings" / "model-providers.json"
_SAFE_PROVIDER_ID = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_SAFE_BASE_URL = re.compile(r"^https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{3,300}$")


class ModelProvider(BaseModel):
    id: str = Field(..., min_length=1, max_length=64)
    name: str = Field("", max_length=64)
    baseURL: str = Field(..., min_length=8, max_length=300)
    apiKey: Optional[str] = Field(default=None, max_length=512)
    models: List[str] = Field(default_factory=list)


def _load_providers() -> List[Dict[str, Any]]:
    try:
        with open(_PROVIDERS_FILE, encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, list) else []
    except (OSError, ValueError):
        return []


def _save_providers(providers: List[Dict[str, Any]]) -> None:
    _PROVIDERS_FILE.parent.mkdir(parents=True, exist_ok=True)
    tmp = _PROVIDERS_FILE.with_suffix(".json.tmp")
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(providers, f, indent=2)
    try:
        os.chmod(tmp, 0o600)  # API keys are secrets — owner-only.
    except OSError:
        pass
    os.replace(tmp, _PROVIDERS_FILE)


def _regenerate_opencode_config() -> None:
    """Re-run apply-settings inside the worker so opencode.json picks up the
    provider change immediately (BATITONG_SKIP_WARMUP avoids spawning a TUI)."""
    try:
        subprocess.run(
            ["docker", "exec", "-e", "BATITONG_SKIP_WARMUP=true",
             _WORKER_CONTAINER, "/root/conf/apply-settings.sh"],
            cwd=str(_REPO_ROOT), capture_output=True, text=True, timeout=30,
        )
    except (OSError, subprocess.SubprocessError):
        pass
    _list_opencode_models_cached.cache_clear()


def _sanitize_provider(p: ModelProvider) -> Dict[str, Any]:
    pid = p.id.strip()
    if not _SAFE_PROVIDER_ID.match(pid):
        raise HTTPException(status_code=400, detail="Invalid provider id (use A-Z a-z 0-9 . _ -)")
    if pid.lower() == "opencode":
        raise HTTPException(status_code=400, detail="Provider id 'opencode' is reserved for the built-in OpenCode runtime")
    base = p.baseURL.strip()
    if not _SAFE_BASE_URL.match(base):
        raise HTTPException(status_code=400, detail="Invalid base URL (must be http(s)://...)")
    models = [str(m).strip() for m in (p.models or []) if str(m).strip()]
    if not models:
        raise HTTPException(status_code=400, detail="At least one model id is required")
    for m in models:
        if not _SAFE_MODEL.match(f"{pid}/{m}"):
            raise HTTPException(status_code=400, detail=f"Invalid model id: {m}")
    out: Dict[str, Any] = {"id": pid, "name": (p.name or pid).strip()[:64],
                           "baseURL": base, "models": models}
    if p.apiKey and p.apiKey.strip():
        out["apiKey"] = p.apiKey.strip()
    return out


def _provider_public(p: Dict[str, Any]) -> Dict[str, Any]:
    """Provider without the secret key (key presence exposed as a boolean)."""
    return {
        "id": p.get("id"), "name": p.get("name"), "baseURL": p.get("baseURL"),
        "models": p.get("models") or [], "hasApiKey": bool(p.get("apiKey")),
    }


@app.get(f"{API_PREFIX}/model-providers")
def list_model_providers() -> Dict[str, Any]:
    """List GUI-added model providers (API keys are never returned)."""
    return {"providers": [_provider_public(p) for p in _load_providers()]}


@app.post(f"{API_PREFIX}/model-providers")
def upsert_model_provider(req: ModelProvider) -> Dict[str, Any]:
    """
    Add or update a paid-API model provider (OpenAI-compatible: OpenRouter,
    OpenAI, DeepSeek, Together, Groq, ...). The key is stored server-side
    (owner-only file) and injected into opencode.json — never sent back.
    """
    new = _sanitize_provider(req)
    providers = _load_providers()
    # Upsert by id; preserve the existing key if the caller omits it (edit w/o re-typing).
    existing = next((p for p in providers if p.get("id") == new["id"]), None)
    if existing and "apiKey" not in new and existing.get("apiKey"):
        new["apiKey"] = existing["apiKey"]
    providers = [p for p in providers if p.get("id") != new["id"]] + [new]
    _save_providers(providers)
    _regenerate_opencode_config()
    return {"status": "saved", "provider": _provider_public(new)}


@app.delete(f"{API_PREFIX}/model-providers/{{provider_id}}")
def delete_model_provider(provider_id: str) -> Dict[str, Any]:
    """Remove a GUI-added model provider and rewrite opencode.json."""
    pid = provider_id.strip()
    providers = _load_providers()
    if not any(p.get("id") == pid for p in providers):
        raise HTTPException(status_code=404, detail="Provider not found")
    _save_providers([p for p in providers if p.get("id") != pid])
    _regenerate_opencode_config()
    return {"status": "deleted", "id": pid}


# ---------------------------------------------------------------------------
# Launch
# ---------------------------------------------------------------------------

def _launch_log_path(launch_id: str) -> Path:
    """Resolve the per-launch log file path (server-derived, no traversal)."""
    return store.LOGS_DIR / f"launch_{launch_id}.log"


def _launch_prompt_path(launch_id: str) -> Path:
    """Sidecar holding the exact launch prompt, so a later Continue can replay the
    SAME steering flags (FOCUS/TECH/SCOPE/ATTACK/...). The campaign JSON only
    persists the engagement mode, not the launch flags."""
    return store.LOGS_DIR / f"launch_{launch_id}.prompt"


def _campaign_for_launch_log(launch_id: str) -> Optional[Dict[str, Any]]:
    """
    Reverse-correlate a finished launch to its campaign.

    POST /launch streams the opencode run's stdout into ``launch_<id>.log``,
    which prints the ``dashboard_init_campaign {"session_id":"…"}`` call
    verbatim. We scan that log for the 8-char ``session_id`` (or full id) of
    each known campaign and return the most recent match.
    """
    log_path = _launch_log_path(launch_id)
    try:
        content = _detokenize_for_user(
            log_path.read_text(encoding="utf-8", errors="replace")
        )
    except OSError:
        return None
    matches: List[Dict[str, Any]] = []
    for c in store.load_campaigns():
        sid = str(c.get("session_id", "")).strip()
        cid = str(c.get("id", "")).strip()
        if sid and (f'"session_id":"{sid}"' in content
                    or f'"session_id": "{sid}"' in content):
            matches.append(c)
        elif cid and cid in content:
            matches.append(c)
    if not matches:
        return None
    # After a model-fallback respawn the SAME log holds MULTIPLE init lines (one
    # per opencode session); the campaign that is actually current/live is the
    # most recently created one, so correlate to that rather than an arbitrary
    # iteration-order match.
    return max(matches, key=lambda c: str(c.get("date", "")))


_FLAG_TOKEN_RE = re.compile(r'([A-Z_]+)\s*=\s*"([^"]*)"')


def _launch_prompt_for_campaign(campaign: Dict[str, Any]) -> Optional[str]:
    """Recover the ORIGINAL launch prompt for a campaign by correlating its
    session_id (or id) to the launch log that created it, then reading that
    launch's `.prompt` sidecar."""
    sid = str(campaign.get("session_id", "")).strip()
    cid = str(campaign.get("id", "")).strip()
    if not (sid or cid):
        return None
    try:
        logs = sorted(store.LOGS_DIR.glob("launch_*.log"),
                      key=lambda p: p.stat().st_mtime, reverse=True)
    except OSError:
        return None
    for logp in logs:
        m = re.match(r"^launch_([a-f0-9]{16})\.log$", logp.name)
        if not m:
            continue
        try:
            content = _detokenize_for_user(
                logp.read_text(encoding="utf-8", errors="replace")
            )
        except OSError:
            continue
        if ((sid and (f'"session_id":"{sid}"' in content
                      or f'"session_id": "{sid}"' in content))
                or (cid and cid in content)):
            try:
                return _launch_prompt_path(m.group(1)).read_text(encoding="utf-8")
            except OSError:
                return None
    return None


def _recover_launch_flags(campaign: Dict[str, Any], skip: "set[str]") -> "list[str]":
    """Recover the original launch FLAG=\"value\" tokens (FOCUS/TECH/SCOPE/ATTACK/
    NOISE/...) so Continue replays the SAME steering, minus the keys the caller
    already sets (e.g. MODE) and MODEL (let adaptive routing pick a live model).
    Each flag is RE-VALIDATED (key charset + quote/newline strip) so a replayed
    flag can never inject — same guarantee as the original /launch."""
    prompt = _launch_prompt_for_campaign(campaign)
    if not prompt:
        return []
    out: "list[str]" = []
    seen: "set[str]" = set()
    for key, value in _FLAG_TOKEN_RE.findall(prompt):
        if key in skip or key in seen or not re.match(r"^[A-Z_]+$", key):
            continue
        safe = value.replace('"', "").replace("\n", " ").strip()[:4000]
        if safe:
            seen.add(key)
            out.append(f'{key}="{safe}"')
        if len(out) >= 24:
            break
    return out


# ---------------------------------------------------------------------------
# Adaptive model FALLBACK — resiliency the big-pickle retirement exposed.
# If a launch dies FAST because its model was retired / rate-limited / out of
# balance / unauthorized, respawn the SAME launch (same id + log, append mode)
# with the next LIVE model in a lazily-built chain, so the browser stream is
# seamless and the campaign still runs. Secure-by-design: model ids are
# _SAFE_MODEL-validated and passed as an argv list (no shell), retries are
# bounded, and a respawn ONLY fires on a real fast-death + failure signature
# (never on a legitimate run that produced real output).
# ---------------------------------------------------------------------------
_LAUNCH_FALLBACK: "Dict[str, Dict[str, Any]]" = {}
_MAX_FALLBACK_ATTEMPTS = 4
_MAX_FALLBACK_ATTEMPTS_PREMIUM = 5
_FALLBACK_MAX_LOG_BYTES = 4500     # tiny log => no real work was done
_FALLBACK_MIN_WORK_BYTES = 400     # exit below this = model produced no real work (dud)
_FALLBACK_TAIL_BYTES = 1600        # bytes at the END of the log scanned for a crash envelope
_STALL_SECONDS = 60                # '*-free' first-output tolerance (fast flash models)
_STALL_SECONDS_STRONG = 180        # big-pickle / paid tier: longer SILENT-reasoning grace
_STALL_MIN_BYTES = 500             # a live model produces far more than this quickly
_HANG_SECONDS = 900                # log stopped growing this long while alive = hung mid-run
_HANG_SECONDS_PREMIUM = 1500       # pro/reasoning models have longer LEGIT silent spans
_OPENCODE_LOG = _PROJECT_ROOT / "batitong-settings" / "log" / "opencode.log"

_QUOTA_FAIL_RE = re.compile(
    r"free usage limit reached|freeusagelimiterror|rate[\s_-]?limit|"
    r"(?<!\d)429(?!\d)|quota exceeded|quota exhausted|account-level quota",
    re.IGNORECASE,
)
# Account-level exhaustion is NOT a model-quality failure: every free Zen model
# shares it, so falling back through the model chain only burns time. Stop.
_ACCOUNT_QUOTA_RE = re.compile(
    r"account-level quota|accountquotaerror|"
    r"all \d+ attempted egress(?:es)? returned 429",
    re.IGNORECASE,
)
_TRANSPORT_FAIL_RE = re.compile(
    r"cannot connect to api|unable to connect|econnreset|etimedout|proxyconnect",
    re.IGNORECASE,
)
_MODEL_FAIL_RE = re.compile(
    r"no provider available|insufficient balance|rate[\s_-]?limit|"
    r"free usage limit reached|freeusagelimiterror|"
    r"(?<!\d)429(?!\d)|payment required|unauthorized|authentication fails|"
    r"invalid api key|model[^\n]{0,40}not found|model is unavailable|"
    r"no endpoints found|quota exceeded|quota exhausted|account-level quota|"
    r"unexpected server error|unknownerror|"
    r"cannot connect to api|unable to connect|"
    r"streaming response failed|request queue is full|overloaded_error|"
    r"upstream request failed|upstream response was not valid json|"
    r"blocked by the provider|content[\s_-]?filter|content[\s_-]?policy",
    re.IGNORECASE,
)

_CRASH_TAIL_RE = re.compile(
    r"upstream request failed|upstream response was not valid json|"
    r"streaming response failed|request queue is full|overloaded_error|"
    r"no provider available|free usage limit reached|unexpected server error|"
    r"blocked by the provider|content[\s_-]?filter|content[\s_-]?policy",
    re.IGNORECASE,
)


def _free_models() -> "list[str]":
    """Zero-cost OpenCode models led by `opencode/big-pickle` then live `*-free` peers."""
    roster = _list_opencode_models_cached(int(time.time()) // 300)
    out = [
        m for m in roster
        if not _needs_paid_credentials(m) and m not in _RETIRED_OR_BROKEN_MODELS
    ]
    if "opencode/big-pickle" in out:
        out = ["opencode/big-pickle"] + [m for m in out if m != "opencode/big-pickle"]
    return out


# Providers whose models need NO operator-supplied API key — the anonymous opencode
# "zen" gateway. Every model here ('*-free' AND opencode/big-pickle) is usable WITHOUT
# payment, so none of them is the paid tier.
_FREE_PROVIDERS = {"opencode"}


def _model_provider(m: Optional[str]) -> str:
    s = str(m or "")
    return s.split("/", 1)[0] if "/" in s else ""


def _needs_paid_credentials(m: Optional[str]) -> bool:
    """True when a model needs an operator-supplied API key (deepseek/*, anthropic/*,
    openai/*, …). These paid models are the DEPTH-picked tier that earns the extended
    fallback budget. opencode/* (zen) needs no key, so it is never the paid tier."""
    return bool(m) and _model_provider(m) not in _FREE_PROVIDERS


def _nocost_strong_models() -> "list[str]":
    """No-cost zen models that are NOT the lightweight '*-free' ones — i.e.
    opencode/big-pickle. Usable without payment and stronger than the flash '*-free'
    models, so they serve as a capable last-resort fallback tail."""
    return [
        m for m in _list_opencode_models_cached(int(time.time()) // 300)
        if not _needs_paid_credentials(m) and not m.endswith("-free")
    ]


def _is_free_model(m: Optional[str]) -> bool:
    """'free' == usable WITHOUT payment (any opencode/* zen model), regardless of a
    '-free' suffix. So opencode/big-pickle is FREE too — not the paid tier. It simply
    is not in the auto-default pool (_free_models, which stays '*-free' for safety)."""
    return bool(m) and not _needs_paid_credentials(m)


def _peer_models(initial: str) -> "list[str]":
    """Other PAID capable models to fall back to BEFORE the no-cost tier, so a pinned
    paid model degrades to a same-tier PEER (same provider first) rather than collapsing
    straight to the weakest free model — preserving engagement DEPTH. No-cost models
    (opencode/*, incl. big-pickle) are reached via the free tail, not here.
    Example: deepseek/deepseek-v4-pro -> deepseek/deepseek-reasoner ->
    deepseek/deepseek-v4-flash -> (then the no-cost tier: *-free … big-pickle)."""
    all_models = _list_opencode_models_cached(int(time.time()) // 300)
    prov = initial.split("/", 1)[0] if "/" in initial else ""
    same: "list[str]" = []
    other: "list[str]" = []
    for m in all_models:
        if m == initial or _is_free_model(m) or not _SAFE_MODEL.match(m):
            continue
        (same if (prov and m.startswith(prov + "/")) else other).append(m)
    return same + other


def _max_attempts_for(initial: Optional[str]) -> int:
    """Respawn budget: a pinned PAID model (needs an API key, picked for depth) gets
    more chances before giving up; no-cost models (incl. big-pickle) get the standard
    budget."""
    return (_MAX_FALLBACK_ATTEMPTS_PREMIUM
            if initial and not _is_free_model(initial)
            else _MAX_FALLBACK_ATTEMPTS)


def _hang_seconds_for(model: Optional[str]) -> int:
    """Mid-run hang tolerance: a paid pro/reasoning model is allowed a longer silent
    span (extended thinking / long tool turns) before the watchdog demotes it; no-cost
    models (incl. big-pickle, which historically hangs) keep the standard tolerance."""
    return (_HANG_SECONDS_PREMIUM
            if model and not _is_free_model(model)
            else _HANG_SECONDS)


def _stall_seconds_for(model: Optional[str]) -> int:
    """First-output (stall) tolerance. The lightweight '*-free' zen models emit their
    first tool-call/text within seconds, so 60s of silence means a dead/stalled model.
    The heavier no-cost model (opencode/big-pickle) and any PAID pro/reasoning model
    front-load a longer SILENT reasoning span before the first visible output on a heavy
    pentest prompt (empirically >60s under the full harness), so they earn a longer grace
    window before the watchdog demotes them. A genuine outage still fails FAST: an explicit
    provider-error string, a crash envelope, or an early EXIT is caught by _try_fallback
    regardless of this timer -- only the ALIVE-and-silent (warming-up) case gets the grace."""
    if not model or model.endswith("-free"):
        return _STALL_SECONDS
    return _STALL_SECONDS_STRONG


def _current_default_model() -> str:
    """The model agents are currently configured with (opencode.json)."""
    try:
        cfg = _read_opencode_json()
        for a in (cfg.get("agent") or {}).values():
            m = a.get("model") if isinstance(a, dict) else None
            if m:
                return str(m)
    except Exception:
        pass
    return _DEFAULT_MODELS[0]


def _sync_agent_models(reasoning_model: str, execution_model: Optional[str] = None) -> None:
    """Rewrite each agent's ``model`` in opencode.json per its ROLE.

    Reasoning-role agents (orchestrators / planner / verifier / oracle / curator — the
    ``live_push.REASONING_ROLE_AGENTS`` set) get ``reasoning_model``; every other
    (execution) agent gets ``execution_model``. When ``execution_model`` is None/blank the
    two collapse to ``reasoning_model`` — i.e. the pre-rotation UNIFORM behaviour, so a
    caller that does not split roles (rotation OFF) is unaffected. Both ids are validated
    against the model-id allowlist; the write is atomic (temp file + rename)."""
    if not reasoning_model or not _SAFE_MODEL.match(reasoning_model):
        return
    exec_model = (execution_model if (execution_model and _SAFE_MODEL.match(execution_model))
                  else reasoning_model)
    try:
        from api import live_push as _lp
        reasoning_roles = set(_lp.REASONING_ROLE_AGENTS)
    except Exception:
        reasoning_roles = {"pentest", "redteam", "bugbounty",
                           "planner", "verifier", "oracle", "curator"}
    try:
        cfg = _read_opencode_json()
        agents = cfg.get("agent")
        if not isinstance(agents, dict):
            return
        changed = False
        for name, a in agents.items():
            if not isinstance(a, dict):
                continue
            want = reasoning_model if name in reasoning_roles else exec_model
            if a.get("model") != want:
                a["model"] = want
                changed = True
        if not changed:
            return
        tmp = _OPENCODE_JSON.with_suffix(".tmp")
        tmp.write_text(json.dumps(cfg, indent=2), encoding="utf-8")
        tmp.replace(_OPENCODE_JSON)
        try:
            # The config contains provider API keys; keep it owner-only even
            # after a UI-triggered model sync rewrite.
            os.chmod(_OPENCODE_JSON, 0o600)
        except OSError:
            pass
    except Exception:
        pass  # best-effort; the primary agent still uses --model


def _resolve_launch_role_models(launch_model: str) -> "tuple[str, str]":
    """For a launch whose primary model is ``launch_model``, resolve (reasoning, execution).
    reasoning = the operator's launch model (unless OPENCODE_REASONING_MODEL pins one);
    execution = the gated adaptive resolver's pick (env pin / auto-rotation) else the
    launch model. Rotation OFF -> both equal launch_model (zero change)."""
    try:
        from api import live_push as _lp
        roster = list(_list_opencode_models_cached(int(time.time()) // 300))
        res = _lp.resolve_role_models(roster, default=launch_model)
        reasoning = res.get("reasoning") or launch_model
        execution = res.get("execution") or launch_model
        if not _SAFE_MODEL.match(reasoning):
            reasoning = launch_model
        if not _SAFE_MODEL.match(execution):
            execution = launch_model
        return reasoning, execution
    except Exception:
        return launch_model, launch_model



def _resolve_initial_model(prompt: str, model: Optional[str]) -> str:
    args = _agent_args_for_prompt(prompt, model)
    if "--model" in args:
        try:
            return args[args.index("--model") + 1]
        except (ValueError, IndexError):
            pass
    return _current_default_model()


def _build_fallback_chain(initial: str) -> "list[str]":
    if not (initial and _SAFE_MODEL.match(initial)):
        return _ordered_free_models()[: 1 + _MAX_FALLBACK_ATTEMPTS]
    free_first = _ordered_free_models()
    if _is_free_model(initial):
        # Plane A: the Zen broker rotates egress per request, so retrying the
        # SAME free model just to use a different proxy only burns fallback
        # attempts. Keep one attempt per free model.
        chain = [initial]
        for m in free_first:
            if m not in chain and _SAFE_MODEL.match(m):
                chain.append(m)
        return chain[: 1 + _MAX_FALLBACK_ATTEMPTS]
    chain = [initial, initial]
    for m in _peer_models(initial):
        if m not in chain and _SAFE_MODEL.match(m):
            chain.append(m)
    for m in free_first:
        if m not in chain and _SAFE_MODEL.match(m):
            chain.append(m)
    return chain[: 1 + _MAX_FALLBACK_ATTEMPTS_PREMIUM]


def _ordered_free_models() -> "list[str]":
    """No-cost models, best-performing first (adaptive routing), so even mid-run recovery
    prefers a proven model. The lightweight '*-free' models lead; the stronger no-cost
    models (opencode/big-pickle) are appended as a capable last-resort TAIL — reachable
    on fallback but never the auto-default (routing/default use _free_models)."""
    models = _free_models()
    try:
        from api import live_push
        best = live_push.best_model_for_scopes([], min_runs=1)
    except Exception:
        best = None
    if best and best in models:
        ordered = [best] + [m for m in models if m != best]
    else:
        ordered = list(models)
    for m in _nocost_strong_models():
        if m not in ordered and _SAFE_MODEL.match(m):
            ordered.append(m)
    return ordered


_TARGET_TOKEN_RE = re.compile(r"TARGET:\s*(\S+)", re.IGNORECASE)


# Operator-preferred PRIMARY model, tried first for an UNPINNED launch when it is
# currently available (listed by `opencode models`). EMPTY by default = fully
# adaptive: let explore/exploit + the history ranker choose. (The old default
# `deepseek/deepseek-v4-pro` is a PAID model whose provider/key was removed, so it
# is never available anyway.) Set BATITONG_PREFERRED_MODEL="<provider>/<model>" to
# pin a preferred primary. Explicit per-launch pins always override everything.
_PREFERRED_MODEL = os.getenv("BATITONG_PREFERRED_MODEL", "").strip()


def _model_available(model: str) -> bool:
    """True when `model` is currently listed by `opencode models` (reachable)."""
    if not (model and _SAFE_MODEL.match(model)):
        return False
    return model in set(_list_opencode_models_cached(int(time.time()) // 300))


def _history_best_model(planes: "list[str]") -> Optional[str]:
    """The best-performing AVAILABLE no-cost (opencode) model from the adaptive
    routing store — this target's known tech planes first, then the global bucket.
    This is the history-informed fallback used when the preferred model is not
    available. Paid/unavailable models are skipped; ranking is by stored quality
    score then run count (a model proven over more runs breaks ties)."""
    try:
        from api import live_push
        stats = live_push.get_model_stats()   # {scope: [ranked {model,score,runs,...}]}
    except Exception:
        return None
    avail = set(_list_opencode_models_cached(int(time.time()) // 300))
    scopes = [p for p in (planes or []) if p in stats] or (
        ["global"] if "global" in stats else [])
    best: Optional[str] = None
    best_key = (-1.0, -1)
    for sc in scopes:
        for row in stats.get(sc, []):
            mdl = str(row.get("model") or "")
            if (mdl not in avail or _needs_paid_credentials(mdl)
                    or int(row.get("runs", 0)) < 1 or not _SAFE_MODEL.match(mdl)):
                continue
            key = (float(row.get("eff_score", row.get("score", 0.0))),
                   int(row.get("runs", 0)))
            if key > best_key:
                best_key, best = key, mdl
    return best


# --- Explore / exploit (bandit-style adaptivity) -----------------------------
# The history ranker (_history_best_model) EXPLOITS: it only ever picks models
# with >= 1 run, so a model opencode rotates in NEW (0 runs) would never be tried
# and could never earn history -> the platform would exploit the already-proven
# models forever and never ADOPT the latest ones. This layer adds bounded, DET-
# ERMINISTIC exploration: on ~1-in-BATITONG_EXPLORE_EVERY web launches (when any
# untried no-cost model is live) it trials one untried model; every other launch
# still exploits. Once a model is measured it becomes a normal ranked candidate,
# so exploration self-terminates until the next new model appears.
# SCOPE: web-api /launch only. The research/CLI path (run_matrix -> opencode run)
# uses the opencode.json default and never calls this; the ablation-gated
# live_push ranker is untouched -> experiment reproducibility is preserved.
_EXPLORE_EVERY = max(0, int(os.getenv("BATITONG_EXPLORE_EVERY", "0") or 0))  # 0 = off by default so big-pickle stays primary
_EXPLORE_SKIP = {"opencode/beam-free"}  # non-tool-capable -> never auto-pick


def _untried_opencode_models() -> "list[str]":
    """Available no-cost opencode (zen) models the routing store has NEVER measured
    (0 runs anywhere). Pool is provider-based (every opencode/* is free) so a new
    model is eligible regardless of whether its NAME carries '-free'. big-pickle is
    skipped as a cold-explore pick (documented to hang); it stays reachable as an
    explicit pin or a fallback tail."""
    avail = [m for m in _list_opencode_models_cached(int(time.time()) // 300)
             if not _needs_paid_credentials(m) and m not in _EXPLORE_SKIP
             and _SAFE_MODEL.match(m)]
    tried: "set[str]" = set()
    try:
        from api import live_push
        for rows in live_push.get_model_stats().values():
            for row in rows:
                if int(row.get("runs", 0)) >= 1:
                    tried.add(str(row.get("model") or ""))
    except Exception:
        return []  # no stats view -> do not explore (fail safe to exploit/default)
    return [m for m in avail if m not in tried]


def _total_recorded_runs() -> int:
    """Total campaigns credited to the routing store — the deterministic clock that
    schedules exploration turns (no randomness, so decisions stay reproducible)."""
    try:
        from api import live_push
        return sum(int(r.get("runs", 0))
                   for r in (live_push.get_model_stats().get("global") or []))
    except Exception:
        return 0


def _explore_model() -> Optional[str]:
    """On a scheduled exploration turn, the untried no-cost model to trial next
    (deterministic pick); else None. Disabled when BATITONG_EXPLORE_EVERY == 0."""
    if _EXPLORE_EVERY <= 0:
        return None
    untried = _untried_opencode_models()
    if not untried:
        return None
    if (_total_recorded_runs() % _EXPLORE_EVERY) != 0:
        return None  # not an exploration turn -> exploit
    return sorted(untried)[0]


def _routed_model_for_prompt(prompt: str) -> Optional[str]:
    """Auto-select the launch model when the operator pinned none:
       1. the PREFERRED model (BATITONG_PREFERRED_MODEL) if currently available;
       2. EXPLORE: on a scheduled turn, trial an untried no-cost model so the
          platform adopts the latest models opencode rotates in (explore/exploit);
       3. else EXPLOIT the history-best AVAILABLE opencode (no-cost) model for this
          target (its known tech planes first, then the global routing bucket);
       4. else None -> opencode's configured default model applies.
    Explicit per-launch pins always win (resolved by the caller BEFORE this runs)."""
    # 1. preferred primary model, when reachable.
    if _PREFERRED_MODEL and _model_available(_PREFERRED_MODEL):
        return _PREFERRED_MODEL
    # 2. EXPLORE — give a genuinely-new no-cost model a scheduled trial.
    explore = _explore_model()
    if explore:
        return explore
    # 3. EXPLOIT — history-informed best available opencode model.
    planes: "list[str]" = []
    m = _TARGET_TOKEN_RE.search(prompt or "")
    host = m.group(1).strip() if m else ""
    if host:
        try:
            from api import live_push
            intel = live_push.get_target_intel(host=host, ip="")
            planes = intel.get("planes") or []
        except Exception:
            planes = []
    return _history_best_model(planes)


def _launch_effective_model(fb: Optional[Dict[str, Any]]) -> Optional[str]:
    """The model that actually produced a launch's result: the last chain model
    after any fallback, else the resolved initial model."""
    if not fb:
        return None
    chain = fb.get("chain")
    idx = int(fb.get("idx", 0))
    if chain and 0 <= idx < len(chain):
        return chain[idx]
    try:
        return _resolve_initial_model(fb.get("prompt", ""), fb.get("model"))
    except Exception:
        return fb.get("model")


def _record_model_outcome_safe(
    cid: str, campaign: "Dict[str, Any]", model: Optional[str]
) -> None:
    """Credit the model for this campaign's result (best-effort, never raises)."""
    if not model:
        return
    try:
        from api import live_push
        fresh = store.load_campaign(cid) or campaign
        # The launch model IS the reasoning/primary tier -> full per-plane + global
        # credit (unchanged) PLUS role:reasoning.
        live_push.record_model_outcome(fresh, model, role="reasoning")
        # If role rotation split execution onto a DIFFERENT model, credit that model's
        # contribution to role:execution ONLY (it assisted; it must not inflate global).
        try:
            _reasoning_m, _execution_m = _resolve_launch_role_models(model)
            if (_execution_m and _execution_m != model
                    and _SAFE_MODEL.match(_execution_m)):
                live_push.record_model_outcome(
                    fresh, _execution_m, role="execution", role_only=True)
        except Exception:
            pass
    except Exception:
        pass


def _opencode_log_size() -> int:
    try:
        return _OPENCODE_LOG.stat().st_size
    except OSError:
        return 0


def _launch_log_size(launch_id: str) -> int:
    try:
        return _launch_log_path(launch_id).stat().st_size
    except OSError:
        return 0


def _child_env_with_proxy(proxy_url: Optional[str]) -> Dict[str, str]:
    """Return a child environment with every proxy variable removed.

    Plane A deliberately does NOT inject per-launch HTTP(S)_PROXY: the Zen
    provider reaches the local broker via ``baseURL`` (127.0.0.1:18885) and the
    broker owns egress selection. A global proxy here would also route every
    OTHER provider (DeepSeek, etc.) through the Zen public pool and break it as
    soon as one proxy dies — exactly the failure captured in
    ``mcp/data/logs/launch_*.log``. Non-Zen providers must stay direct.
    """
    env = dict(os.environ)
    for k in (
        "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY",
        "http_proxy", "https_proxy", "all_proxy",
    ):
        env.pop(k, None)
    return env


def _register_fallback(
    launch_id: str, prompt: str, model: Optional[str], proxy_url: Optional[str] = None
) -> None:
    try:
        initial = _resolve_initial_model(prompt, model)
    except Exception:
        initial = model
    cur_sz = _launch_log_size(launch_id)
    _LAUNCH_FALLBACK[launch_id] = {
        "prompt": prompt, "model": model, "chain": None,
        "idx": 0, "started_at": time.time(), "attempts": 0,
        "log_offset": cur_sz, "opencode_log_offset": _opencode_log_size(),
        "last_size": cur_sz, "last_growth_at": time.time(),
        "initial": initial, "max_attempts": _max_attempts_for(initial),
        "proxy_url": proxy_url,
    }


def _respawn_launch(
    launch_id: str, prompt: str, model: str, proxy_url: Optional[str] = None
) -> bool:
    """Respawn a launch under the SAME id/log with a forced model (append mode)."""
    try:
        log_file = open(_launch_log_path(launch_id), "a", encoding="utf-8")
    except OSError:
        return False
    try:
        _st0 = _LAUNCH_FALLBACK.get(launch_id) or {}
        _chain = _st0.get("chain") or []
        _idx = int(_st0.get("idx", 0))
        _prev = _chain[_idx - 1] if 0 < _idx <= len(_chain) else (_st0.get("model") or "")
        _via = f" [via proxy {proxy_url}]" if proxy_url else " [direct]"
        log_file.write(
            "\n[BATITONG][DEGRADED] model fallback -> " + str(model)
            + ((" (from " + str(_prev) + ")") if _prev else "")
            + _via
            + " -- engagement continues under E5 recovery policy. This run is flagged degraded.\n"
        )
        log_file.flush()
    except Exception:
        pass
    new_offset = _launch_log_size(launch_id)
    oc_offset = _opencode_log_size()
    try:
        proc = subprocess.Popen(
            [str(_LAUNCH_SCRIPT), prompt, *_agent_args_for_prompt(prompt, model)],
            cwd=str(_REPO_ROOT),
            env=_child_env_with_proxy(proxy_url),
            stdout=log_file,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
    except OSError:
        log_file.close()
        return False
    finally:
        log_file.close()
    _LAUNCH_PROCS[launch_id] = proc
    _FINALIZED_LAUNCHES.discard(launch_id)
    st = _LAUNCH_FALLBACK.get(launch_id)
    if st:
        st["started_at"] = time.time()
        st["log_offset"] = new_offset
        st["opencode_log_offset"] = oc_offset
        st["last_size"] = new_offset
        st["last_growth_at"] = time.time()
        st["degraded"] = True
        st["degraded_model"] = model
        st["proxy_url"] = proxy_url
    return True


def _try_fallback(launch_id: str) -> bool:
    """On process EXIT: fall back if the model failed (explicit signature) or
    exited having produced essentially no work (a silent dud / retired model)."""
    st = _LAUNCH_FALLBACK.get(launch_id)
    if not st:
        return False
    # Race guard: a concurrent watcher may already have respawned a live proc.
    proc = _LAUNCH_PROCS.get(launch_id)
    if proc is not None and proc.poll() is None:
        return False
    if int(st.get("attempts", 0)) >= int(st.get("max_attempts", _MAX_FALLBACK_ATTEMPTS)):
        return False
    try:
        content = _launch_log_path(launch_id).read_text(
            encoding="utf-8", errors="replace")
    except OSError:
        return False
    size = len(content)
    # Case A: explicit provider/model failure string in an otherwise small log.
    if size <= _FALLBACK_MAX_LOG_BYTES and _MODEL_FAIL_RE.search(content):
        return _do_fallback(launch_id, "unavailable")
    # Case A2: the run did real work then CRASHED on a transient provider/gateway error
    # at the END (e.g. "Upstream request failed / not valid JSON" while dispatching a
    # specialist). Respawn/continue on the next model instead of finalizing as 'failed'.
    # Tail-only, so an early error that was already recovered does not re-trigger.
    tail = content[-_FALLBACK_TAIL_BYTES:] if size > _FALLBACK_TAIL_BYTES else content
    if _CRASH_TAIL_RE.search(tail):
        return _do_fallback(launch_id, "provider crash mid-run", try_resume=True)
    # Case B: the process exited having produced essentially no output — a real
    # campaign never finishes this small, so treat it as a dead/retired model.
    if size < _FALLBACK_MIN_WORK_BYTES:
        return _do_fallback(launch_id, "produced no output")
    return False


def _kill_launch_worker(launch_id: str, model: Optional[str]) -> None:
    """Kill a launch's host process group AND its in-container opencode worker
    (matched by the stalled model) so a respawn never runs two workers.
    NOTE: with concurrent launches on the SAME model the pkill could hit both —
    acceptable for the rare stall case; single-launch is the norm."""
    proc = _LAUNCH_PROCS.get(launch_id)
    if proc is not None and proc.poll() is None:
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass
    if model and _SAFE_MODEL.match(model):
        try:
            subprocess.run(
                ["docker", "exec", _WORKER_CONTAINER, "pkill", "-9", "-f", model],
                capture_output=True, timeout=8,
            )
        except Exception:
            pass


def _try_opencode_log_error_fallback(launch_id: str) -> bool:
    """Fast E5 detector (~3s): OpenCode writes stream errors (`Free usage limit reached`,
    `Model is unavailable`) ONLY to `batitong-settings/log/opencode.log` while stdout
    stays silent. Inspect newly appended error lines since `opencode_log_offset`, update
    PROXY_MANAGER cooldowns, terminate the hung worker, and trigger failover immediately."""
    st = _LAUNCH_FALLBACK.get(launch_id)
    if not st or int(st.get("attempts", 0)) >= int(st.get("max_attempts", _MAX_FALLBACK_ATTEMPTS)):
        return False
    if not _OPENCODE_LOG.is_file():
        return False
    try:
        cur_sz = _OPENCODE_LOG.stat().st_size
        offset = int(st.get("opencode_log_offset", 0) or 0)
        if cur_sz <= offset:
            return False
        with open(_OPENCODE_LOG, "rb") as fh:
            fh.seek(max(0, offset))
            delta = fh.read(min(65536, cur_sz - offset)).decode("utf-8", errors="replace")
        st["opencode_log_offset"] = cur_sz
    except OSError:
        return False

    err_lines = [
        ln for ln in delta.splitlines()
        if "level=ERROR" in ln and "small=true" not in ln and _MODEL_FAIL_RE.search(ln)
    ]
    if not err_lines:
        return False

    joined = "\n".join(err_lines)
    chain = st.get("chain")
    if chain is None:
        chain = _build_fallback_chain(
            _resolve_initial_model(st["prompt"], st.get("model")))
        st["chain"] = chain
    idx = int(st.get("idx", 0))
    cur_model = chain[idx] if idx < len(chain) else st.get("model")
    cur_proxy = st.get("proxy_url")

    # Plane A: only Zen failures may influence the shared LLM egress pool.
    # A DeepSeek/other-provider transport error must NOT put DIRECT or a Zen
    # proxy into cooldown — those providers are direct-only by design.
    provider_ids = {
        p.lower() for p in re.findall(r"providerID=([A-Za-z0-9._-]+)", joined)
    }
    zen_error = not provider_ids or provider_ids == {"opencode"}

    # Zen free-tier account/IP exhaustion is not fixed by trying another free
    # model: they share the same account/quota. Stop the launch instead of
    # burning through the fallback chain for ~20 minutes.
    if zen_error and _ACCOUNT_QUOTA_RE.search(joined):
        try:
            with open(_launch_log_path(launch_id), "a", encoding="utf-8") as fh:
                fh.write(
                    "\n[BATITONG][FATAL] Zen account-level quota exhausted on every "
                    "available egress. Stopping launch; model fallback cannot help. "
                    "Wait for the quota reset or use a dedicated non-Zen provider "
                    "(DeepSeek/paid API). A proxy only changes the IP, not the account quota.\n"
                )
        except OSError:
            pass
        _kill_launch_worker(launch_id, cur_model)
        _finalize_launch_campaign(launch_id, "failed")
        return True

    if _QUOTA_FAIL_RE.search(joined) and zen_error:
        PROXY_MANAGER.mark_quota_limited(cur_proxy)
        reason = "quota/rate-limited"
    elif _TRANSPORT_FAIL_RE.search(joined) and zen_error:
        PROXY_MANAGER.mark_transport_failure(cur_proxy)
        reason = "proxy/network transport error"
    else:
        reason = "upstream stream error"

    grew = (_launch_log_size(launch_id) - int(st.get("log_offset", 0) or 0)) >= 120
    _kill_launch_worker(launch_id, cur_model)
    return _do_fallback(launch_id, reason, try_resume=grew, rotate_proxy=True)


def _try_stall_fallback(launch_id: str) -> bool:
    """On a RUNNING launch that stalled (a retired/hung model produces ~nothing):
    kill the stalled worker and fall back to the next model."""
    st = _LAUNCH_FALLBACK.get(launch_id)
    if not st or int(st.get("attempts", 0)) >= int(st.get("max_attempts", _MAX_FALLBACK_ATTEMPTS)):
        return False
    chain = st.get("chain")
    if chain is None:
        chain = _build_fallback_chain(
            _resolve_initial_model(st["prompt"], st.get("model")))
        st["chain"] = chain
    idx = int(st.get("idx", 0))
    stalled_model = chain[idx] if idx < len(chain) else st.get("model")
    if time.time() - float(st.get("started_at", 0)) < _stall_seconds_for(stalled_model):
        return False
    try:
        size = _launch_log_path(launch_id).stat().st_size
    except OSError:
        return False
    attempt_bytes = size - int(st.get("log_offset", 0) or 0)
    if attempt_bytes >= _STALL_MIN_BYTES:
        return False  # produced real output on this attempt — not stalled
    if st.get("proxy_url"):
        PROXY_MANAGER.mark_transport_failure(st.get("proxy_url"))
    _kill_launch_worker(launch_id, stalled_model)
    return _do_fallback(launch_id, "stalled", rotate_proxy=bool(st.get("proxy_url")))


def _try_hang_fallback(launch_id: str) -> bool:
    """On a RUNNING launch whose log STOPPED GROWING for a long time — a model
    that hung mid-engagement (the worker is alive but a stream never returned) —
    kill the hung worker and fall back to the next model.

    This is distinct from _try_stall_fallback, which only catches an EARLY hang
    (before any real output, log < _STALL_MIN_BYTES). A hang AFTER the run has
    already produced substantial output — the common free-model failure that
    leaves a campaign 'running' for hours with narrated-but-unpushed findings —
    is invisible to that size gate, so we track log GROWTH over time instead.

    The threshold is deliberately generous (_HANG_SECONDS): no single legitimate
    tool command + model turn stays silent that long, so a live scan is never
    mistaken for a hang.
    """
    st = _LAUNCH_FALLBACK.get(launch_id)
    if not st or int(st.get("attempts", 0)) >= int(st.get("max_attempts", _MAX_FALLBACK_ATTEMPTS)):
        return False
    try:
        size = _launch_log_path(launch_id).stat().st_size
    except OSError:
        return False
    now = time.time()
    if size > int(st.get("last_size", 0)):
        # The log grew since the last check -> the model is alive; reset the clock.
        st["last_size"] = size
        st["last_growth_at"] = now
        return False
    # Tier-aware tolerance: a pro/reasoning model is allowed a longer silent span
    # (extended thinking / long tool turn) before it is judged hung.
    _ch = st.get("chain")
    _idx = int(st.get("idx", 0))
    _cur_model = (_ch[_idx] if _ch and 0 <= _idx < len(_ch)
                  else st.get("initial") or st.get("model"))
    if now - float(st.get("last_growth_at", now)) < _hang_seconds_for(_cur_model):
        return False
    # Genuinely hung: resolve the current model, kill it, advance the chain.
    chain = st.get("chain")
    if chain is None:
        chain = _build_fallback_chain(
            _resolve_initial_model(st["prompt"], st.get("model")))
        st["chain"] = chain
    idx = int(st.get("idx", 0))
    hung_model = chain[idx] if idx < len(chain) else st.get("model")
    _kill_launch_worker(launch_id, hung_model)
    return _do_fallback(launch_id, "hung (no output)", try_resume=True)


def _supersede_launch_campaign(launch_id: str, reason: str) -> None:
    """Retire a launch's CURRENT campaign right before a model-fallback respawn.

    A respawn starts a NEW opencode session, and campaign_id is derived from the
    session (`camp_<day>_<session>`), so the respawned worker necessarily creates
    a NEW campaign. Without retiring the old one, every fallback leaves TWO
    'running' campaigns for the same target. We (1) reliably terminate the
    outgoing worker by its TARGET token — model-name pkill is unreliable, which is
    how two workers end up racing — then (2) mark the outgoing campaign aborted
    (superseded). This runs BEFORE the respawn, when only the OLD worker exists,
    so the target-token kill can never hit the not-yet-spawned new worker.
    Best-effort; never raises. Findings on the retired campaign are preserved and
    still feed the target's cross-run intel that seeds the respawn.
    """
    try:
        camp = _campaign_for_launch_log(launch_id)
    except Exception:
        camp = None
    if not camp or _campaign_status(camp.get("status")) != "live":
        return
    cid = str(camp.get("id", "")).strip()
    if not cid:
        return
    # (1) Kill the outgoing in-container worker reliably (target-token scan). Only
    # the old worker exists at this point, so this cannot hit the respawn.
    try:
        token = _campaign_target_token(camp)
        if token:
            _kill_opencode_workers(token)
    except Exception:
        pass
    # (2) Retire the outgoing campaign so exactly one campaign is live per launch.
    try:
        camp["status"] = "aborted"
        camp["duration_seconds"] = _elapsed_seconds(camp.get("date"))
        note = str(camp.get("executive_summary", "") or "")
        marker = f"[superseded by model fallback: {reason}]"
        if "[superseded" not in note:
            camp["executive_summary"] = (note + " " + marker).strip()
        store.save_campaign(camp)
    except Exception:
        pass


_RESUME_MARKER = "[RESUME — prior model attempt interrupted"


def _with_resume_directive(prompt: str) -> str:
    """Append a one-time RESUME directive so a re-spawned (post-fallback) run BUILDS
    ON accumulated target memory instead of restarting recon from zero (Seam 6). The
    interrupted run's in-context ledger is lost, but its proven planes/findings are
    persisted per-target, so the fresh model should reload and drive them, not redo
    first-pass discovery. Idempotent (never double-appends)."""
    if not prompt or _RESUME_MARKER in prompt:
        return prompt
    return prompt.rstrip() + (
        "\n\n" + _RESUME_MARKER + "; its proven planes/findings are persisted in "
        "target memory]. Immediately after dashboard_init_campaign, call "
        "batitong_dashboard_get_target_intel(host=<target>) and BUILD ON the accumulated "
        "planes / known_findings / lessons: re-verify the highest-severity prior leads "
        "LIVE and drive them to the mode ceiling FIRST, rather than repeating first-pass "
        "recon from zero."
    )


# --- Seam 6: true opencode session-resume for a mid-run HANG ------------------ #
# The stored campaign session_id is the MCP server's own uuid (NOT the opencode
# `ses_...` id), and opencode won't self-create a session from an unknown -s id, so
# resume must locate the REAL opencode session. opencode session titles reference the
# target (e.g. "Red team assessment of acme.com"), so we match the newest session whose
# title contains the target host. If no confident match, the caller falls back to a
# cold respawn — never resume a wrong (e.g. MoA/oracle) session.
_SES_ID_RE = re.compile(r"^(ses_[A-Za-z0-9]+)\b")

_RESUME_CONTINUATION_MSG = (
    "[SYSTEM] Your previous model turn on THIS session hung and was replaced by a fresh "
    "model. Do NOT restart: you are continuing the SAME engagement and the SAME campaign — "
    "its recon, pushed findings, recorded footholds and attempt history are all in this "
    "session above. Review your last state, then CONTINUE from the last incomplete step: "
    "drive open exploitable leads to the mode ceiling, then run the TESTER (STEP C.4) and "
    "VERIFIER (STEP C.5) and finalize. Do NOT re-init the campaign or repeat completed recon."
)


def _target_host_from_prompt(prompt: str) -> str:
    """Extract the bare target host from a launch prompt's TARGET: token (scheme /
    path / port stripped) for matching an opencode session title."""
    m = _TARGET_TOKEN_RE.search(prompt or "")
    if not m:
        return ""
    raw = re.sub(r"^\w+://", "", m.group(1).strip())
    raw = raw.split("/")[0].split("?")[0].split(":")[0]
    return raw.strip().lower()


def _opencode_session_for_target(host: str) -> Optional[str]:
    """Newest opencode session id whose title references this target host, or None
    (best-effort; caller falls back to a cold respawn on None)."""
    host = (host or "").strip().lower()
    if not host:
        return None
    try:
        out = subprocess.run(
            ["docker", "exec", _WORKER_CONTAINER, "opencode", "session", "list"],
            cwd=str(_REPO_ROOT), capture_output=True, text=True, timeout=20,
        ).stdout or ""
    except (OSError, subprocess.SubprocessError):
        return None
    for line in out.splitlines():   # `session list` is newest-first
        s = line.strip()
        m = _SES_ID_RE.match(s)
        if m and host in s.lower():
            return m.group(1)
    return None


def _respawn_launch_resume(
    launch_id: str, ses_id: str, model: str, proxy_url: Optional[str] = None
) -> bool:
    """CONTINUE the hung opencode session with a fresh model/egress so the new turn
    inherits the full in-session ledger AND the SAME campaign — preserving `--agent <mode>`
    so OpenCode v1.18.35 never reverts to the default `build` agent."""
    st = _LAUNCH_FALLBACK.get(launch_id)
    orig_prompt = st.get("prompt", "") if st else ""
    try:
        log_file = open(_launch_log_path(launch_id), "a", encoding="utf-8")
    except OSError:
        return False
    try:
        _via = f" [via proxy {proxy_url}]" if proxy_url else " [direct]"
        log_file.write(
            "\n[BATITONG][DEGRADED] resuming opencode session " + ses_id + " with model "
            + str(model) + _via + " (in-session context PRESERVED; same campaign).\n"
        )
        log_file.flush()
    except Exception:
        pass
    new_offset = _launch_log_size(launch_id)
    oc_offset = _opencode_log_size()
    try:
        proc = subprocess.Popen(
            [str(_LAUNCH_SCRIPT), _RESUME_CONTINUATION_MSG,
             *_agent_args_for_prompt(orig_prompt, model), "-s", ses_id],
            cwd=str(_REPO_ROOT),
            env=_child_env_with_proxy(proxy_url),
            stdout=log_file, stderr=subprocess.STDOUT,
            start_new_session=True,
        )
    except OSError:
        log_file.close()
        return False
    finally:
        log_file.close()
    _LAUNCH_PROCS[launch_id] = proc
    _FINALIZED_LAUNCHES.discard(launch_id)
    if st:
        st["started_at"] = time.time()
        st["log_offset"] = new_offset
        st["opencode_log_offset"] = oc_offset
        st["last_size"] = new_offset
        st["last_growth_at"] = time.time()
        st["degraded"] = True
        st["degraded_model"] = model
        st["resumed_session"] = ses_id
        st["proxy_url"] = proxy_url
    return True


def _record_model_failure_safe(model: Optional[str], prompt: str) -> None:
    """Best-effort: credit a fallback abandonment as a FAILURE for the OUTGOING model
    (per the target's known planes + global), feeding the reliability-aware ranking in
    get_model_stats. Web-launch path only; never raises."""
    if not (model and _SAFE_MODEL.match(model)):
        return
    try:
        from api import live_push
        planes: "list[str]" = []
        host = _target_host_from_prompt(prompt or "")
        if host:
            try:
                planes = (live_push.get_target_intel(host=host, ip="").get("planes")
                          or [])
            except Exception:
                planes = []
        live_push.record_model_failure(model, planes)
    except Exception:
        pass


def _do_fallback(
    launch_id: str, reason: str, try_resume: bool = False, rotate_proxy: bool = False
) -> bool:
    """Advance to the next model/egress in the chain and respawn the launch (same id/log)."""
    st = _LAUNCH_FALLBACK.get(launch_id)
    if not st or int(st.get("attempts", 0)) >= int(st.get("max_attempts", _MAX_FALLBACK_ATTEMPTS)):
        return False
    chain = st.get("chain")
    if chain is None:
        chain = _build_fallback_chain(
            _resolve_initial_model(st["prompt"], st.get("model")))
        st["chain"] = chain
    st["idx"] = int(st.get("idx", 0)) + 1
    if reason == "stalled":
        # A duplicate of the model that just stalled is not a recovery: it merely
        # buys another silent timeout. Skip same-model duplicates so a pinned
        # reasoning model falls through to its same-provider peer (e.g.
        # Deepseek/deepseek-v4-pro -> Deepseek/deepseek-flash) before the free
        # Zen tail. Provider errors keep the duplicate retry (transient failures).
        while st["idx"] < len(chain) and chain[st["idx"]] == chain[st["idx"] - 1]:
            st["idx"] += 1
    if st["idx"] >= len(chain):
        return False
    cur, nxt = chain[st["idx"] - 1], chain[st["idx"]]
    st["attempts"] = int(st.get("attempts", 0)) + 1
    # Plane A: egress is owned by the local Zen broker, not by per-launch
    # HTTP(S)_PROXY env. Keep the state field for UI/back-compat but never
    # select a proxy here (that previously broke non-Zen providers).
    next_proxy = None
    # Only penalize model quality when failure was NOT an IP quota/proxy transport issue
    if "quota" not in reason and "transport" not in reason:
        _record_model_failure_safe(cur, st.get("prompt", ""))
    try:
        with open(_launch_log_path(launch_id), "a", encoding="utf-8") as fh:
            fh.write(
                f"\n\x1b[93m⚠ model '{cur}' {reason} — falling back to '{nxt}' "
                f"(attempt {st['attempts']}/{int(st.get('max_attempts', _MAX_FALLBACK_ATTEMPTS))})\x1b[0m\n\n"
            )
    except OSError:
        pass
    if try_resume:
        ses_id = (
            st.get("resumed_session")
            or _opencode_session_for_target(_target_host_from_prompt(st["prompt"]))
        )
        if ses_id and _respawn_launch_resume(launch_id, ses_id, nxt, proxy_url=next_proxy):
            return True
    _supersede_launch_campaign(launch_id, f"model {cur} {reason}")
    return _respawn_launch(
        launch_id, _with_resume_directive(st["prompt"]), nxt, proxy_url=next_proxy
    )


def _reap_or_fallback(launch_id: str, status: str) -> str:
    """'respawned' if a model-fallback restarted the launch, else finalize it."""
    from api.ablation import ablated as _ablated
    if not _ablated("fallback") and _try_fallback(launch_id):
        return "respawned"
    _finalize_launch_campaign(launch_id, status)
    return "finalized"


def _finalize_launch_campaign(launch_id: str, status: str) -> None:
    """
    Auto-generate the report and mark the campaign terminal when its launch
    process exits, in case the agent never called dashboard_finalize_campaign.

    Idempotent: only writes if the campaign is not already finalized with a
    report, and never runs twice for the same launch.
    """
    if launch_id in _FINALIZED_LAUNCHES:
        return
    _FINALIZED_LAUNCHES.add(launch_id)
    fb = _LAUNCH_FALLBACK.pop(launch_id, None)
    launch_model = _launch_effective_model(fb)

    try:
        campaign = _campaign_for_launch_log(launch_id)
    except Exception:
        return
    if not campaign:
        return

    cid = str(campaign.get("id", "")).strip()
    if not cid:
        return

    cur_status = _campaign_status(campaign.get("status"))
    has_report = bool(str(campaign.get("report_path", "")).strip())
    already_final = cur_status in {"completed", "failed", "partial", "stopped"} and has_report

    if not already_final:
        try:
            from api import live_push  # local import: keeps app import cheap

            live_push.finalize_campaign(
                campaign_id=cid,
                duration_seconds=int(campaign.get("duration_seconds", 0) or 0),
                executive_summary=str(campaign.get("executive_summary", "") or ""),
                report_markdown=None,  # None -> auto-generate from stored findings
                final_status=status if status in {"completed", "failed"} else "completed",
                force_finalize=True,  # safety net: the launch process already exited,
                                      # so close it regardless of the depth gate.
            )
        except Exception:
            # Never let report generation crash the request/stream path.
            pass

    # Phase 1: record the terminal campaign and (only when explicitly enabled via
    # BATITONG_RUNTIME_AUTO_RETEST) enqueue one bounded, cooldown-aware retest.
    # The runtime watermark makes this idempotent even if the reaper finalizes
    # the same campaign again. Default OFF = no behavior change.
    try:
        fresh = store.load_campaign(cid)
        if fresh:
            _runtime_auto_retest(fresh, _campaign_status(fresh.get("status")))
    except Exception:
        pass

    # Adaptive routing: credit the model that produced this run (once per launch,
    # after the campaign is in its final state) so future launches on this stack
    # route to the best performer. BUT a run that FELL BACK to another model produced
    # its findings with a MIX of models — crediting any single model would POISON the
    # adaptive routing signal (self-reinforcing degradation), so skip crediting for a
    # degraded run; it is not a clean per-model signal.
    degraded = bool(fb and (fb.get("degraded")
                            or int(fb.get("idx", 0) or 0)
                            or int(fb.get("attempts", 0) or 0)))
    if degraded:
        try:
            with open(_launch_log_path(launch_id), "a", encoding="utf-8") as _fh:
                _fh.write("[BATITONG][DEGRADED] model-outcome crediting skipped "
                          "(mixed-model run; not a clean per-model routing signal).\n")
        except OSError:
            pass
    else:
        _record_model_outcome_safe(cid, campaign, launch_model)


# ---------------------------------------------------------------------------
# Orphan reconciliation: a web-api restart clears the in-memory launch registry
# (_LAUNCH_PROCS / _LAUNCH_FALLBACK), so any launch that was in flight becomes
# unmanaged — the reaper can no longer finalize it and its campaign is left
# 'running' forever (the in-container worker survives a web-api restart). This
# self-healing pass reconciles 'running' campaigns against the ACTUAL live
# workers and retires the ones nothing is backing.
# ---------------------------------------------------------------------------
_RECONCILE_GRACE_SECONDS = 180      # never retire a campaign younger than this
_RECONCILE_EVERY_ITERS = 40         # reaper loops ~3s -> reconcile ~every 2 min


def _live_worker_cmdlines() -> "list[str]":
    """cmdlines of live `opencode run TARGET:` workers in the worker container."""
    script = (
        'for p in /proc/[0-9]*; do '
        '  [ -r "$p/cmdline" ] || continue; '
        '  c=$(tr "\\0" " " < "$p/cmdline" 2>/dev/null) || continue; '
        '  case "$c" in *"opencode run TARGET:"*) printf "%s\\n" "$c";; esac; '
        'done'
    )
    try:
        r = subprocess.run(
            ["docker", "exec", _WORKER_CONTAINER, "sh", "-c", script],
            cwd=str(_REPO_ROOT), capture_output=True, text=True, timeout=15,
        )
    except (OSError, subprocess.SubprocessError):
        return []
    # Keep only real worker cmdlines: `opencode run TARGET: <host> ...`. The
    # regex requires a concrete host right after TARGET:, which excludes this
    # scanner's own `sh -c` process (its script text contains the literal
    # `opencode run TARGET:"` pattern but no real host).
    return [
        ln for ln in (r.stdout or "").splitlines()
        if re.search(r'opencode run TARGET:\s+[^"\s]', ln)
    ]


def _focus_signature(prompt: Optional[str]) -> str:
    """A short, stable FOCUS fingerprint used to match a campaign to its live
    worker (the worker cmdline echoes the launch FOCUS)."""
    if not prompt:
        return ""
    m = re.search(r'FOCUS\s*=\s*"([^"]{1,60})', prompt)
    return (m.group(1).strip()[:24] if m else "")


def _reconcile_orphaned_campaigns(dry_run: bool = False) -> "list[str]":
    """Retire 'running' campaigns that no live worker is backing (launches orphaned
    by a web-api restart). Each live worker is claimed by at most one running
    campaign — first by exact TARGET+FOCUS, then TARGET-only — so a target with N
    genuine concurrent runs keeps exactly its N live campaigns and only the
    unbacked extras are aborted. Never retires a campaign younger than the grace
    window (a just-spawned worker may not be visible yet). Read-only when dry_run.
    Returns the campaign ids identified as orphaned."""
    try:
        running = [c for c in store.load_campaigns()
                   if _campaign_status(c.get("status")) == "live"]
    except Exception:
        return []
    if not running:
        return []
    workers = _live_worker_cmdlines()
    used = [False] * len(workers)

    def _claim(host: str, sig: str, require_sig: bool) -> bool:
        for i, w in enumerate(workers):
            if used[i]:
                continue
            # Match the host token followed by an OPTIONAL :port. The worker cmdline
            # advertises the FULL launch target (e.g. `TARGET: 192.168.100.119:4000`)
            # while the campaign token is host-only, so a strict (\s|$) boundary would
            # fail to claim the live worker and WRONGLY orphan a running host:port
            # campaign mid-engagement (then its pushes get rejected as terminal).
            if not re.search(r"TARGET:\s*" + re.escape(host) + r"(?::\d+)?(\s|$)", w):
                continue
            if require_sig and (not sig or sig not in w):
                continue
            used[i] = True
            return True
        return False

    enriched = [
        (c, _campaign_target_token(c) or "",
         _focus_signature(_launch_prompt_for_campaign(c)))
        for c in running
    ]
    # Pass 1: exact TARGET+FOCUS claims (so a signature-less orphan can't steal a
    # worker that actually belongs to a matching campaign).
    remaining = [t for t in enriched
                 if not (t[1] and t[2] and _claim(t[1], t[2], True))]
    # Pass 2: TARGET-only claims; whatever cannot claim a worker is orphaned.
    orphaned: "list[str]" = []
    for c, host, _sig in remaining:
        if not host or _claim(host, "", False):
            continue
        if _elapsed_seconds(c.get("date")) < _RECONCILE_GRACE_SECONDS:
            continue
        cid = str(c.get("id", "")).strip()
        if not cid:
            continue
        orphaned.append(cid)
        if not dry_run:
            try:
                note = str(c.get("executive_summary", "") or "")
                has_report = bool(str(c.get("report_path", "")).strip())
                try:
                    nfind = len(store.load_vulnerabilities(cid))
                except Exception:
                    nfind = 0
                # HONEST TERMINAL STATE. A worker that died mid-run (opencode crash on a
                # heavy dispatch, OR free-model rate-limit exhaustion after the fallback
                # budget) but COLLECTED findings is 'partial' — not 'aborted'. Only a run
                # that produced NOTHING is a bare abort. Partial preserves the findings and
                # auto-generates a report so the operator still gets the deliverable, while
                # the status honestly says "did not complete".
                if nfind > 0:
                    recon_note = note if "[reconciled" in note else (
                        note + " [reconciled: worker exited mid-run — "
                        "partial results preserved]").strip()
                    if not has_report:
                        try:
                            from api import live_push
                            live_push.finalize_campaign(
                                campaign_id=cid,
                                duration_seconds=_elapsed_seconds(c.get("date")),
                                executive_summary=recon_note,
                                report_markdown=None,  # None -> auto-generate from findings
                                final_status="partial",
                                force_finalize=True,
                            )
                            continue
                        except Exception:
                            pass
                    # Already had a report but was still 'running' -> flip to partial.
                    c["status"] = "partial"
                    c["duration_seconds"] = _elapsed_seconds(c.get("date"))
                    c["executive_summary"] = recon_note
                    store.save_campaign(c)
                    continue
                # No findings at all -> bare abort (nothing was achieved).
                recon_note = note if "[reconciled" in note else (
                    note + " [reconciled: orphaned launch — no live worker]").strip()
                c["status"] = "aborted"
                c["duration_seconds"] = _elapsed_seconds(c.get("date"))
                c["executive_summary"] = recon_note
                store.save_campaign(c)
            except Exception:
                pass
    return orphaned


async def _launch_reaper() -> None:
    """
    Background watchdog: finalize campaigns whose launch process has exited even
    when no browser is connected to the launch/campaign terminal stream.
    """
    _iter = 0
    while True:
        try:
            for lid, proc in list(_LAUNCH_PROCS.items()):
                if proc.poll() is not None:
                    status = "completed" if proc.returncode in (0, None) else "failed"
                    if _reap_or_fallback(lid, status) == "finalized":
                        _LAUNCH_PROCS.pop(lid, None)
                else:
                    # Still running — catch opencode.log stream errors (~3s), early
                    # stalls, and mid-run hangs in strict order.
                    if not _try_opencode_log_error_fallback(lid):
                        if not _try_stall_fallback(lid):
                            _try_hang_fallback(lid)
        except Exception:
            pass
        # Periodically self-heal 'running' campaigns orphaned by a web-api restart
        # (their launch is no longer in _LAUNCH_PROCS, so the checks above skip
        # them). Retires only campaigns with no live worker backing them.
        _iter += 1
        if _iter % _RECONCILE_EVERY_ITERS == 0:
            try:
                _reconcile_orphaned_campaigns()
            except Exception:
                pass
        await asyncio.sleep(3.0)


_PROXY_MAINTAINER_POLL_SECONDS = 20.0


async def _proxy_pool_maintainer() -> None:
    """Background watchdog: adaptive re-verification for `PROXY_MANAGER`'s proxy
    chain. Free public proxies die within minutes, so a pool verified once at
    Settings-Refresh time decays quickly; this periodically calls
    `maybe_auto_refresh()` (reactive sentinel-file trigger from the Zen Gateway
    Forwarder + proactive health-floor/TTL staleness checks — see its docstring)
    so the operator never has to manually click Refresh mid-campaign."""
    while True:
        try:
            PROXY_MANAGER.maybe_auto_refresh()
        except Exception:
            pass
        await asyncio.sleep(_PROXY_MAINTAINER_POLL_SECONDS)


@app.on_event("startup")
async def _start_launch_reaper() -> None:
    # Requeue only jobs that were running when THIS web-api process died. This
    # is a startup-only mutation; importing the module (CLI/health script) must
    # never touch the live queue.
    try:
        CAMPAIGN_RUNTIME.recover_startup()
    except Exception as exc:
        print(f"[runtime] startup recovery failed: {exc}", file=sys.stderr)
    asyncio.create_task(_launch_reaper())
    asyncio.create_task(_proxy_pool_maintainer())
    asyncio.create_task(_campaign_runtime_loop())


@app.post(f"{API_PREFIX}/launch")
def launch_campaign(req: LaunchRequest) -> Dict[str, Any]:
    """
    Spawn a new pentest via the batitong CLI.

    Security:
      - Target is strictly validated against an allow-list regex.
      - The command is assembled as an argv list (no shell=True), so the
        target/flags cannot inject shell metacharacters.
      - stdout/stderr are captured to a server-named log file so the launch
        terminal WebSocket can stream live output to the browser.
    """
    target = req.target.strip()
    if not _SAFE_TARGET.match(target):
        raise HTTPException(status_code=400, detail="Invalid target format")

    if not _LAUNCH_SCRIPT.exists():
        raise HTTPException(status_code=503, detail="Launch script not available")

    # Build the prompt string. Flags are validated key/value pairs.
    prompt_parts = [f"TARGET: {target}"]
    if req.flags:
        for key, value in req.flags.items():
            if not re.match(r"^[A-Z_]+$", key):
                raise HTTPException(status_code=400, detail=f"Invalid flag name: {key}")
            safe_value = str(value).replace('"', "").replace("\n", " ").strip()
            if safe_value:
                prompt_parts.append(f'{key}="{safe_value}"')
    prompt = " ".join(prompt_parts)

    launch_id, pid = _spawn_launch(prompt)
    return {
        "status": "starting",
        "launch_id": launch_id,
        "pid": pid,
        "prompt": prompt,
        "message": "Campaign launched. Watch /campaigns for the new session.",
    }


@app.post(f"{API_PREFIX}/prompt")
def run_prompt(req: PromptRequest) -> Dict[str, Any]:
    """
    Dispatch a free-form operator prompt to the opencode worker (web parity with
    the TUI prompt box).

    Security model:
      - The prompt is handed to ``batitong.sh`` as a single argv element via
        ``_spawn_launch`` (``subprocess.Popen([script, prompt])``, no
        ``shell=True``), so its text can NEVER inject host shell commands —
        identical guarantee to POST /launch.
      - Control characters / NUL bytes are stripped and CRLF is normalized; the
        request model caps the length at 8000 chars.
      - The worker runs inside the isolated ``opencode`` container, and the
        web-api port is never published to the host (compose ``expose`` only) —
        it is reachable solely through the auth-gated web-ui reverse proxy.
    """
    if not _LAUNCH_SCRIPT.exists():
        raise HTTPException(status_code=503, detail="Launch script not available")

    prompt = _PROMPT_CTRL_CHARS.sub("", req.prompt)
    prompt = prompt.replace("\r\n", "\n").replace("\r", "\n").strip()
    if not prompt:
        raise HTTPException(status_code=400, detail="Prompt is empty after sanitization")

    launch_id, pid = _spawn_launch(prompt, model=req.model)
    return {
        "status": "starting",
        "launch_id": launch_id,
        "pid": pid,
        "prompt": prompt,
        "message": "Prompt dispatched to the opencode worker.",
    }


# Engagement MODE -> opencode orchestrator agent. Each mode has its OWN agent
# file with mode-appropriate rules of engagement; pentest.md must NOT govern
# redteam/bugbounty (its low-noise constraints would throttle them).
_MODE_AGENT = {
    "pentest": "pentest", "wapt": "pentest", "pt": "pentest",
    "redteam": "redteam", "red_team": "redteam", "offsec": "redteam", "rt": "redteam",
    "bugbounty": "bugbounty", "bug_bounty": "bugbounty", "bb": "bugbounty",
}

# Provider/model identifiers are of the form "provider/model[:tag]" — allow only
# this safe character set so an operator-supplied MODEL can never be argv-abused.
_SAFE_MODEL = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/:-]{0,120}$")


def _agent_args_for_prompt(prompt: str, model: Optional[str] = None) -> "list[str]":
    """
    Return the opencode `run` flags for a prompt: `--agent <name>` selecting the
    orchestrator for the prompt's MODE, and `--model <id>` when a valid model is
    given explicitly or via a MODEL="..." flag in the prompt (lets the GUI pick a
    model to dodge rate limits).
    """
    p = prompt or ""
    m = re.search(r'MODE\s*=\s*"?([A-Za-z_-]+)"?', p)
    mode = (m.group(1).strip().lower().replace("-", "_") if m else "pentest")
    args = ["--agent", _MODE_AGENT.get(mode, "pentest")]

    chosen = (model or "").strip()
    if not chosen:
        mm = re.search(r'MODEL\s*=\s*"?([A-Za-z0-9][A-Za-z0-9._/:-]*)"?', p)
        chosen = mm.group(1).strip() if mm else ""
    if chosen and _SAFE_MODEL.match(chosen):
        args += ["--model", chosen]
    return args


def _resolve_launch_model(prompt: str, model: Optional[str] = None) -> Optional[str]:
    """Resolve the launch model once, using the documented precedence.

    Model precedence (adaptive routing is a LAST resort and must NEVER override
    an explicit choice):
      1. a model passed by the caller (the Prompt console picker / scheduler),
      2. a MODEL="..." pin the operator set in the launch prompt,
      3. adaptive routing to the historically best free model for this target.
    Shared by /launch, /continue, and the campaign runtime so a queued job uses
    the same model it was admitted for.
    """
    chosen = (model or "").strip()
    if not chosen:
        mm = re.search(r'MODEL\s*=\s*"?([A-Za-z0-9][A-Za-z0-9._/:-]*)"?', prompt)
        if mm and _SAFE_MODEL.match(mm.group(1)):
            chosen = mm.group(1).strip()
    if not chosen:
        routed = _routed_model_for_prompt(prompt)
        if routed:
            chosen = routed
    return chosen or None


def _spawn_launch(prompt: str, model: Optional[str] = None) -> "tuple[str, int]":
    """
    Spawn the batitong CLI for ``prompt`` and register it for live streaming.

    Shared by POST /launch and the campaign Continue endpoint. Returns the
    server-generated ``launch_id`` and the child process pid.
    """
    model = _resolve_launch_model(prompt, model)

    # ── FIX: propagate the resolved model to ALL agents in opencode.json ──
    # The --model CLI flag only overrides the PRIMARY agent; sub-agents dispatched
    # by the orchestrator read their model from opencode.json.  Without this sync,
    # sub-agents silently use the boot-time $FINAL_MODEL instead of the per-launch
    # model the user selected (or the adaptive router chose).
    #
    # ROLE ROTATION: the launch model is the REASONING tier; execution specialists get
    # the execution-tier model when role rotation is enabled (env pin / auto), else the
    # same model (uniform — zero change). _resolve_launch_role_models is gated + validated.
    if model:
        _reasoning_m, _execution_m = _resolve_launch_role_models(model)
        _sync_agent_models(_reasoning_m, _execution_m)

    launch_id = secrets.token_hex(8)
    try:
        store.LOGS_DIR.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(store.LOGS_DIR, 0o700)
        except OSError:
            pass
        log_file = open(_launch_log_path(launch_id), "w", encoding="utf-8")
        try:
            os.chmod(_launch_log_path(launch_id), 0o600)
        except OSError:
            pass
    except OSError as exc:
        raise HTTPException(
            status_code=500, detail=f"Failed to prepare launch log: {exc}"
        ) from exc

    # Persist the launch prompt so a later Continue can replay the SAME steering
    # flags (FOCUS/TECH/SCOPE/ATTACK/...); the campaign JSON only stores the mode.
    try:
        _prompt_path = _launch_prompt_path(launch_id)
        _prompt_path.write_text(prompt, encoding="utf-8")
        os.chmod(_prompt_path, 0o600)
    except OSError:
        pass

    # Plane A: no per-launch proxy env. Zen reaches the local broker via its
    # baseURL; every other provider stays direct.
    selected_proxy = None
    try:
        proc = subprocess.Popen(
            [str(_LAUNCH_SCRIPT), prompt, *_agent_args_for_prompt(prompt, model)],
            cwd=str(_REPO_ROOT),
            env=_child_env_with_proxy(selected_proxy),
            stdout=log_file,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
    except OSError as exc:
        log_file.close()
        raise HTTPException(status_code=500, detail=f"Failed to launch: {exc}") from exc
    finally:
        # The child holds its own duplicated fd; release the parent's copy.
        log_file.close()

    _LAUNCH_PROCS[launch_id] = proc
    _register_fallback(launch_id, prompt, model, proxy_url=selected_proxy)
    return launch_id, proc.pid


# ---------------------------------------------------------------------------
# Campaign runtime (Phase 1): durable retest scheduler + launch admission
#
# See docs/campaign-runtime.md. The scheduler lives in the web-api process
# because this process already owns _spawn_launch/_LAUNCH_PROCS and Docker
# access. It never executes tools, never writes findings, and never changes the
# Zen forwarder/redaction path; it only decides WHEN the existing launcher may
# start a queued follow-up run.
# ---------------------------------------------------------------------------

_RUNTIME_ACTIVE_CACHE: Dict[str, Any] = {"at": 0.0, "count": 0, "models": []}
_RUNTIME_ACTIVE_CACHE_TTL_S = 30.0


def _runtime_live_worker_snapshot() -> "tuple[int, list[str]]":
    """Count real campaign workers, not just this process's launch handles.

    A web-api restart clears ``_LAUNCH_PROCS`` while the in-container worker
    survives. Falling back to the /proc scan prevents the scheduler from
    double-launching during that window. The scan is cached for 30 s and only
    runs when no in-memory launch is alive.
    """
    now = time.time()
    in_memory = sum(1 for p in list(_LAUNCH_PROCS.values()) if p.poll() is None)
    cache_fresh = (
        now - float(_RUNTIME_ACTIVE_CACHE.get("at") or 0.0) < _RUNTIME_ACTIVE_CACHE_TTL_S
    )
    if cache_fresh:
        cached_count = int(_RUNTIME_ACTIVE_CACHE.get("count") or 0)
        cached_models = list(_RUNTIME_ACTIVE_CACHE.get("models") or [])
        # Never undercount a launch this process still owns. The scan is a
        # *hint* about workers that survived a restart, not a replacement for
        # the in-memory registry.
        return max(in_memory, cached_count), cached_models
    count = 0
    models: List[str] = []
    try:
        for line in _live_worker_cmdlines():
            count += 1
            match = re.search(r"--model(?:=|\s+)([^\s\"']+)", line)
            if match:
                models.append(match.group(1))
    except Exception:
        pass
    _RUNTIME_ACTIVE_CACHE.update({"at": now, "count": count, "models": models})
    return max(in_memory, count), models


def _runtime_admit(job: Dict[str, Any]) -> "tuple[bool, str, int]":
    """Admission gate: the only place that decides a queued run may start."""
    campaign_id = str(job.get("campaign_id") or "")
    try:
        campaign = store.load_campaign(campaign_id)
    except Exception:
        campaign = None

    # A retest must not race the run it is meant to follow.
    if campaign and _campaign_status(campaign.get("status")) == "live":
        return False, "source campaign still live", 60

    active, _models = _runtime_live_worker_snapshot()
    cap = max(1, int(CAMPAIGN_RUNTIME.cfg.max_active))
    if active >= cap:
        return False, f"active-run cap reached ({active}/{cap})", 15

    # Zen only: honour the broker's account cooldown / dead-egress state. This
    # is the same state the forwarder enforces, read via the dashboard overlay,
    # so a queued run never burns quota during a known cooldown.
    model = str(job.get("model") or "")
    if model.startswith("opencode/"):
        try:
            snap = PROXY_MANAGER.snapshot()
        except Exception:
            snap = {}
        try:
            account_cd = int(snap.get("account_cooldown_remaining_s") or 0)
        except (TypeError, ValueError):
            account_cd = 0
        if account_cd > 0:
            return False, f"zen account cooldown {account_cd}s", max(
                30, min(account_cd + 5, 3600)
            )
        direct_ok = bool(snap.get("direct_healthy", True))
        try:
            healthy_proxies = int(snap.get("healthy_proxy_count") or 0)
        except (TypeError, ValueError):
            healthy_proxies = 0
        if not direct_ok and healthy_proxies == 0:
            try:
                wait_s = int(snap.get("direct_cooldown_remaining_s") or 300)
            except (TypeError, ValueError):
                wait_s = 300
            return False, "zen egress cooling down", max(30, min(wait_s + 5, 3600))

    return True, "", 0


def _runtime_launch(job: Dict[str, Any]) -> "tuple[str, int]":
    """Spawn a queued job through the same validated launcher as /launch."""
    prompt = str(job.get("prompt") or "")
    model = str(job.get("model") or "").strip() or None
    return _spawn_launch(prompt, model=model)


def _runtime_launch_alive(launch_id: str) -> bool:
    proc = _LAUNCH_PROCS.get(str(launch_id or ""))
    return bool(proc and proc.poll() is None)


def _runtime_campaign(campaign_id: str) -> Optional[Dict[str, Any]]:
    return store.load_campaign(campaign_id)


def _runtime_newer_campaign(campaign: Dict[str, Any]) -> bool:
    """True when the operator already continued this target in a newer campaign.

    Auto-retest must not re-run a target when a newer run already exists; the
    operator's manual action is authoritative.
    """
    target_id = str(campaign.get("target_id") or "")
    created = str(campaign.get("date") or "")
    cid = str(campaign.get("id") or "")
    if not target_id or not created:
        return False
    try:
        for other in store.load_campaigns():
            if str(other.get("id") or "") == cid:
                continue
            if str(other.get("target_id") or "") != target_id:
                continue
            if str(other.get("date") or "") > created:
                return True
    except Exception:
        return False
    return False


def _runtime_job_model(prompt: str) -> str:
    """Resolve the model a queued job will use, including opencode's default.

    An empty id would make the admission gate blind to the Zen/DeepSeek split.
    Freezing the resolved default in the job keeps the queue, the UI, and the
    actual launch on the same model.
    """
    try:
        model = _resolve_launch_model(prompt, None) or _current_default_model()
    except Exception:
        model = ""
    return model if model and _SAFE_MODEL.match(model) else ""


def _runtime_auto_retest(campaign: Dict[str, Any], status: str) -> None:
    """Record a terminal campaign and optionally enqueue a bounded retest.

    Default OFF (``BATITONG_RUNTIME_AUTO_RETEST`` empty): this only writes a
    watermark. The watermark + per-target daily cap in the runtime keep an
    enabled policy one-shot and loop-safe.
    """
    try:
        prompt, mode, _recovered, target = _build_continue_prompt(campaign)
    except Exception:
        return
    model = _runtime_job_model(prompt)
    try:
        CAMPAIGN_RUNTIME.note_terminal(
            campaign, status, prompt=prompt, model=model, mode=mode, target=target
        )
    except Exception as exc:
        print(f"[runtime] auto-retest skipped: {exc}", file=sys.stderr)


CAMPAIGN_RUNTIME = runtime_mod.CampaignRuntime(
    store.DATA_DIR / "runtime.json",
    runtime_mod.RuntimeHooks(
        launch=_runtime_launch,
        admit=_runtime_admit,
        launch_alive=_runtime_launch_alive,
        campaign=_runtime_campaign,
        newer_campaign=_runtime_newer_campaign,
    ),
)


async def _campaign_runtime_loop() -> None:
    """Durable scheduler tick. Runs in a worker thread; never blocks the loop."""
    # Let the app finish starting and the reaper reconcile orphaned campaigns.
    await asyncio.sleep(5.0)
    while True:
        try:
            # Warm the worker-count cache OUTSIDE the runtime file lock: the
            # /proc scan can take seconds and must not block /runtime/status.
            await asyncio.to_thread(_runtime_live_worker_snapshot)
            await asyncio.to_thread(CAMPAIGN_RUNTIME.tick)
        except Exception as exc:
            print(f"[runtime] tick failed: {exc}", file=sys.stderr)
        await asyncio.sleep(max(1.0, min(300.0, CAMPAIGN_RUNTIME.cfg.tick_seconds)))


# ---------------------------------------------------------------------------
# Campaign lifecycle: stop / continue / delete
# ---------------------------------------------------------------------------

def _campaign_target_token(campaign: Dict[str, Any]) -> Optional[str]:
    """Resolve the launch ``TARGET:`` token for a campaign (its target host)."""
    target = store.load_target(str(campaign.get("target_id", "")))
    if not target:
        return None
    token = str(target.get("host") or target.get("ip") or "").strip()
    return token or None


def _kill_opencode_workers(target_token: str) -> int:
    """
    Signal the in-container ``opencode run`` worker(s) for ``target_token``.

    The worker survives the death of the host-side launch client (docker exec
    does not forward signals to the exec'd process), so an orphaned worker must
    be terminated inside the container. We exec a /proc scanner that matches the
    exact ``TARGET: <token> `` prefix (trailing space prevents over-matching a
    longer target), sends SIGTERM, then escalates to SIGKILL after a short grace.

    The token is passed via an environment variable (``-e``) so it can never be
    interpreted as shell syntax.
    """
    if not target_token:
        return 0

    script = (
        'killed=0; '
        'for p in /proc/[0-9]*; do '
        '  [ -r "$p/cmdline" ] || continue; '
        '  c=$(tr "\\0" " " < "$p/cmdline" 2>/dev/null) || continue; '
        '  case "$c" in *"opencode run"*) : ;; *) continue ;; esac; '
        '  case "$c" in *"TARGET: $BT_KILL_TARGET "*|*"TARGET: $BT_KILL_TARGET:"*) : ;; *) continue ;; esac; '
        '  kill -TERM "$(basename "$p")" 2>/dev/null && killed=$((killed+1)); '
        'done; '
        'sleep 2; '
        'for p in /proc/[0-9]*; do '
        '  [ -r "$p/cmdline" ] || continue; '
        '  c=$(tr "\\0" " " < "$p/cmdline" 2>/dev/null) || continue; '
        '  case "$c" in *"opencode run"*) : ;; *) continue ;; esac; '
        '  case "$c" in *"TARGET: $BT_KILL_TARGET "*|*"TARGET: $BT_KILL_TARGET:"*) : ;; *) continue ;; esac; '
        '  kill -KILL "$(basename "$p")" 2>/dev/null; '
        'done; '
        'echo "$killed"'
    )
    try:
        result = subprocess.run(
            [
                "docker", "exec",
                "-e", f"BT_KILL_TARGET={target_token}",
                _WORKER_CONTAINER, "sh", "-c", script,
            ],
            cwd=str(_REPO_ROOT),
            capture_output=True,
            text=True,
            timeout=30,
        )
    except (OSError, subprocess.SubprocessError):
        return 0
    try:
        return int((result.stdout or "0").strip().splitlines()[-1])
    except (ValueError, IndexError):
        return 0


def _terminate_tracked_launch_for_campaign(campaign_id: str) -> None:
    """Best-effort: kill the host-side launch process group for a campaign."""
    for lid, proc in list(_LAUNCH_PROCS.items()):
        try:
            camp = _campaign_for_launch_log(lid)
        except Exception:
            camp = None
        if not camp or str(camp.get("id", "")) != campaign_id:
            continue
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
        except Exception:
            try:
                proc.terminate()
            except Exception:
                pass
        # Prevent the reaper / terminal followers from re-finalizing as completed.
        _FINALIZED_LAUNCHES.add(lid)
        _LAUNCH_PROCS.pop(lid, None)


def _elapsed_seconds(date_str: Any) -> int:
    """Seconds between an ISO-8601 campaign ``date`` and now (clamped >= 0)."""
    try:
        s = str(date_str or "").replace("Z", "+00:00")
        started = datetime.fromisoformat(s)
        if started.tzinfo is None:
            started = started.replace(tzinfo=timezone.utc)
        return max(0, int((datetime.now(timezone.utc) - started).total_seconds()))
    except (ValueError, TypeError):
        return 0


@app.post(f"{API_PREFIX}/campaigns/{{campaign_id}}/stop")
def stop_campaign(campaign_id: str) -> Dict[str, Any]:
    """
    Stop a live campaign: terminate its running worker and mark it aborted.

    Idempotent — stopping an already-terminal campaign returns its current
    shape without error.
    """
    campaign = store.load_campaign(campaign_id)
    if not campaign:
        raise HTTPException(status_code=404, detail="Campaign not found")

    if _campaign_status(campaign.get("status")) != "live":
        return _shape_campaign(campaign)

    target_token = _campaign_target_token(campaign)
    killed = _kill_opencode_workers(target_token) if target_token else 0
    _terminate_tracked_launch_for_campaign(campaign_id)

    campaign["status"] = "aborted"
    campaign["duration_seconds"] = _elapsed_seconds(campaign.get("date"))
    store.save_campaign(campaign)

    shaped = _shape_campaign(store.load_campaign(campaign_id) or campaign)
    shaped["workers_terminated"] = killed
    return shaped


def _build_continue_prompt(campaign: Dict[str, Any]) -> "tuple[str, str, int, str]":
    """Build the replay prompt for Continue / a scheduled retest.

    Single source of truth: the manual Continue endpoint and the campaign
    runtime must re-dispatch the SAME target, engagement mode, and steering
    flags. Returns ``(prompt, mode, recovered_count, target)``.
    """
    target = _campaign_target_token(campaign)
    if not target:
        raise HTTPException(status_code=400, detail="Cannot resolve campaign target")
    if not _SAFE_TARGET.match(target):
        raise HTTPException(status_code=400, detail="Campaign target is not launchable")

    # Preserve the original engagement mode so the SAME orchestrator agent and
    # rules of engagement are re-applied. _agent_args_for_prompt() parses this
    # MODE token to pick pentest/redteam/bugbounty; without it, Continue would
    # fall back to the pentest orchestrator regardless of the campaign's mode.
    # We ALSO replay the original launch steering (FOCUS/TECH/SCOPE/ATTACK/...)
    # recovered from the launch sidecar, so a continued run keeps the same
    # tech-focus / skill priming as the first launch (not a broad re-plan).
    mode = str(campaign.get("engagement_mode", "") or "").strip().lower()
    parts = [f"TARGET: {target}"]
    if mode in _MODE_AGENT:
        parts.append(f'MODE="{mode}"')
    recovered = _recover_launch_flags(campaign, skip={"MODE", "MODEL", "TARGET"})
    parts += recovered
    return " ".join(parts), mode, len(recovered), target


@app.post(f"{API_PREFIX}/campaigns/{{campaign_id}}/continue")
def continue_campaign(campaign_id: str) -> Dict[str, Any]:
    """
    Resume a stopped/failed/completed campaign by relaunching its target.

    Batitong has no opencode-session-level resume that maps cleanly to a
    campaign, so Continue re-dispatches the agent against the same target. The
    persistent dashboard retains prior findings, so the new run builds on the
    existing assessment data rather than starting from a blank slate.

    The campaign's original ``engagement_mode`` (pentest/redteam/bugbounty) is
    preserved by re-emitting it as ``MODE="…"`` in the prompt, so Continue keeps
    the SAME orchestrator + rules of engagement as the original launch instead of
    silently defaulting to the low-noise ``pentest`` orchestrator.
    """
    campaign = store.load_campaign(campaign_id)
    if not campaign:
        raise HTTPException(status_code=404, detail="Campaign not found")

    if _campaign_status(campaign.get("status")) == "live":
        raise HTTPException(status_code=409, detail="Campaign is already running")

    if not _LAUNCH_SCRIPT.exists():
        raise HTTPException(status_code=503, detail="Launch script not available")

    prompt, mode, recovered, target = _build_continue_prompt(campaign)
    launch_id, pid = _spawn_launch(prompt)
    return {
        "status": "starting",
        "launch_id": launch_id,
        "pid": pid,
        "prompt": prompt,
        "campaign_id": campaign_id,
        "engagement_mode": mode or "pentest",
        "focus_restored": recovered,
        "message": (
            f"Resuming {mode or 'pentest'} assessment of {target}. "
            "Watch /campaigns for activity."
        ),
    }


@app.get(f"{API_PREFIX}/runtime/status")
def runtime_status() -> Dict[str, Any]:
    """Scheduler limits, queued jobs, and the live admission state.

    This is the operator view of docs/campaign-runtime.md. It exposes no proxy
    credentials or raw provider data — only the same health numbers the Settings
    proxy panel already shows.
    """
    state = CAMPAIGN_RUNTIME.status()
    try:
        snap = PROXY_MANAGER.snapshot()
    except Exception:
        snap = {}
    active, models = _runtime_live_worker_snapshot()
    state["admission"] = {
        "active_launches": active,
        "active_models": models,
        "account_cooldown_remaining_s": int(
            snap.get("account_cooldown_remaining_s") or 0
        ),
        "direct_healthy": bool(snap.get("direct_healthy", True)),
        "healthy_proxy_count": int(snap.get("healthy_proxy_count") or 0),
        "require_canary_effective": bool(
            (snap.get("policy") or {}).get("require_canary_effective")
        ),
    }
    return state


@app.get(f"{API_PREFIX}/campaigns/{{campaign_id}}/schedule")
def get_campaign_schedule(campaign_id: str) -> Dict[str, Any]:
    """Jobs associated with a campaign (active first, newest first)."""
    if not store.load_campaign(campaign_id):
        raise HTTPException(status_code=404, detail="Campaign not found")
    return {
        "campaign_id": campaign_id,
        "jobs": CAMPAIGN_RUNTIME.status_for_campaign(campaign_id),
    }


@app.get(f"{API_PREFIX}/campaigns/{{campaign_id}}/blackboard")
def get_campaign_blackboard(campaign_id: str) -> Dict[str, Any]:
    """Read-only projection of the campaign's facts/intents/hints.

    The MCP server (inside the opencode container) is the writer; this endpoint
    is the dashboard reader. It never mutates the blackboard and inherits the
    dashboard auth middleware.
    """
    if not store.load_campaign(campaign_id):
        raise HTTPException(status_code=404, detail="Campaign not found")
    try:
        from api.blackboard import BLACKBOARD
        return BLACKBOARD.snapshot(campaign_id)
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Blackboard unavailable: {exc}") from exc


@app.post(f"{API_PREFIX}/campaigns/{{campaign_id}}/schedule")
def schedule_campaign_retest(
    campaign_id: str, req: ScheduleRetestRequest
) -> Dict[str, Any]:
    """Create/update the single active retest job for a campaign.

    Idempotent: calling twice updates the existing pending/running job instead
    of creating a second worker. Admission is evaluated at tick time, so this
    endpoint never launches synchronously and never blocks the request.
    """
    campaign = store.load_campaign(campaign_id)
    if not campaign:
        raise HTTPException(status_code=404, detail="Campaign not found")
    if not _LAUNCH_SCRIPT.exists():
        raise HTTPException(status_code=503, detail="Launch script not available")

    prompt, mode, recovered, target = _build_continue_prompt(campaign)
    model = _runtime_job_model(prompt)
    try:
        job = CAMPAIGN_RUNTIME.schedule(
            campaign_id,
            target=target,
            prompt=prompt,
            model=model,
            mode=mode or "pentest",
            delay_seconds=req.delay_seconds,
            interval_seconds=req.interval_seconds,
            max_runs=req.max_runs,
            reason=req.reason or "operator",
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    try:
        runtime_state = CAMPAIGN_RUNTIME.status()
        model_text = str(job.get("model") or "")
        provider = model_text.split("/", 1)[0] if "/" in model_text else ""
        provider_cap = int(CAMPAIGN_RUNTIME.cfg.max_per_provider)
        provider_active = int(
            (runtime_state.get("running_by_provider") or {}).get(provider) or 0
        )
        if provider and provider_active >= provider_cap:
            ready, reason, retry_s = (
                False, f"provider {provider} cap reached ({provider_active}/{provider_cap})", 30,
            )
        else:
            ready, reason, retry_s = _runtime_admit(job)
    except Exception:
        ready, reason, retry_s = False, "admission unavailable", 60
    return {
        "status": "scheduled",
        "campaign_id": campaign_id,
        "target": target,
        "engagement_mode": mode or "pentest",
        "focus_restored": recovered,
        "model": model,
        "job": job,
        "admission": {
            "ready": ready,
            "reason": reason,
            "retry_after_s": retry_s,
        },
    }


@app.delete(f"{API_PREFIX}/runtime/jobs/{{job_id}}")
def cancel_runtime_job(job_id: str) -> Dict[str, Any]:
    """Cancel a queued job. A launch already in flight is not killed."""
    job = CAMPAIGN_RUNTIME.cancel(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Job not found")
    return {"status": job.get("status", "cancelled"), "job": job}


@app.delete(f"{API_PREFIX}/campaigns/{{campaign_id}}")
def delete_campaign(campaign_id: str) -> Dict[str, Any]:
    """
    Permanently delete a campaign and its per-campaign data (findings,
    infrastructure). A live campaign must be stopped first. Report files are
    preserved on the Reports page.
    """
    campaign = store.load_campaign(campaign_id)
    if not campaign:
        raise HTTPException(status_code=404, detail="Campaign not found")

    if _campaign_status(campaign.get("status")) == "live":
        raise HTTPException(
            status_code=409,
            detail="Stop the campaign before deleting it",
        )

    removed = store.delete_campaign(campaign_id)
    return {"status": "deleted", "campaign_id": campaign_id, "removed": removed}


# ===========================================================================
# MOBILE OFFSEC — ADB device bridge
#
# These routes relay commands to the batitong toolbox container via
# `docker exec batitong adb …` — the same mechanism used by MCP tools.
# The web-api container already has /var/run/docker.sock mounted.
#
# Endpoints:
#   GET  /api/v1/mobile/devices
#   GET  /api/v1/mobile/screenshot/{serial}
#   POST /api/v1/mobile/input/{serial}
#   WS   /api/v1/mobile/logcat/{serial}
# ===========================================================================

_ADB_SERIAL_RE = re.compile(r"^[A-Za-z0-9:._\-]{3,64}$")
_MOBILE_CONTAINER = os.getenv("MOBILE_CONTAINER", "batitong")


def _adb_run(*args: str, timeout: int = 15) -> subprocess.CompletedProcess:
    """Run an adb command in the toolbox container via docker exec."""
    cmd = ["docker", "exec", _MOBILE_CONTAINER, "adb", *args]
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)


def _parse_adb_devices(raw: str) -> List[Dict[str, Any]]:
    """Parse `adb devices -l` output into structured records."""
    devices: List[Dict[str, Any]] = []
    for line in raw.splitlines():
        line = line.strip()
        if not line or line.startswith("List of devices"):
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        serial, state = parts[0], parts[1]
        attrs: Dict[str, str] = {}
        for token in parts[2:]:
            if ":" in token:
                k, _, v = token.partition(":")
                attrs[k] = v
        devices.append(
            {
                "serial": serial,
                "state": state,  # device | offline | unauthorized | no permissions
                "model": attrs.get("model", attrs.get("product", serial)),
                "transport": attrs.get("transport_id", ""),
                "product": attrs.get("product", ""),
                "rooted": None,   # resolved below for connected devices
                "frida_ready": None,
            }
        )
    return devices


def _check_rooted(serial: str) -> bool:
    """Quick heuristic: try `adb -s {serial} shell id` — rooted if uid=0."""
    try:
        r = _adb_run("-s", serial, "shell", "id", timeout=5)
        return "uid=0" in r.stdout
    except Exception:
        return False


def _check_frida(serial: str) -> bool:
    """Check if frida-server is running on the device."""
    try:
        r = _adb_run("-s", serial, "shell", "ps", "-A", timeout=5)
        return "frida-server" in r.stdout
    except Exception:
        return False


# ---------------------------------------------------------------------------
# TOOLBOX READINESS — offsec skill toolchain preflight (mirrors the MCP
# `offsec_toolcheck` tool). Probes `command -v` for each skill's CLI tools
# inside the batitong toolbox so the UI can show what is ready vs missing and
# how to enable the rest. Tool names come from a fixed catalog (no user input).
# ---------------------------------------------------------------------------
_TOOLBOX_CATALOG: Dict[str, Dict[str, Any]] = {
    "network-services": {
        "enable": "apt: nmap  (naabu/masscan/httpx/nuclei already in image)",
        "tools": ["nmap", "naabu", "masscan", "httpx", "nuclei", "ffuf"],
    },
    "binary-exploitation": {
        "enable": "apt: gdb file binutils nasm patchelf | pip: pwntools ropgadget ropper | gem: one_gadget",
        "tools": ["file", "gdb", "checksec", "ROPgadget", "ropper", "one_gadget",
                  "patchelf", "nasm", "pwn", "nm", "objdump", "readelf"],
    },
    "reverse-engineering": {
        "enable": "apt: radare2 binwalk foremost upx-ucl yara ltrace strace file | pip: capa | ghidra: manual",
        "tools": ["radare2", "r2", "rabin2", "ltrace", "strace", "binwalk",
                  "foremost", "upx", "yara", "capa", "gdb", "file", "ghidra"],
    },
    "password-cracking": {
        "enable": "apt: john hashcat | pip: hashid name-that-hash | *2john ship with john",
        "tools": ["hashcat", "john", "hashid", "name-that-hash", "zip2john",
                  "keepass2john", "hcxpcapngtool"],
    },
    "firmware-iot": {
        "enable": "apt: binwalk qemu-user-static flashrom openocd | pip: unblob jefferson ubi_reader | sasquatch: manual",
        "tools": ["binwalk", "unblob", "sasquatch", "jefferson", "flashrom",
                  "openocd", "qemu-mipsel-static", "qemu-arm-static"],
    },
    "container-escape": {
        "enable": "apt: docker.io util-linux (nsenter/capsh) | amicontained/deepce/cdk: manual download",
        "tools": ["docker", "nsenter", "capsh", "unshare", "amicontained", "deepce", "cdk"],
    },
    "mobile-android-offsec": {
        "enable": "baked into the batitong image (rebuild batitong if missing)",
        "tools": ["adb", "frida", "jadx", "apktool", "objection", "mitmdump"],
    },
    "wireless-attacks": {
        "enable": "EXTERNAL/HARDWARE — needs a monitor-mode adapter on the HOST; capture there, crack captures here",
        "tools": ["aircrack-ng", "airmon-ng", "hcxdumptool", "reaver", "bettercap", "bluetoothctl"],
    },
    "phishing-initial-access": {
        "enable": "EXTERNAL/INFRA — gophish/evilginx2/modlishka run on dedicated red-team infra, not the toolbox",
        "tools": ["gophish", "evilginx2", "modlishka", "cewl"],
    },
}
_TOOL_NAME_RE = re.compile(r"^[A-Za-z0-9._+-]{1,64}$")


@app.get(f"{API_PREFIX}/toolbox/readiness")
def toolbox_readiness() -> Dict[str, Any]:
    """
    Preflight the offensive-security toolchain: per skill/category, which CLI
    tools are installed in the batitong toolbox vs missing, plus how to enable
    the missing ones. Mirrors the MCP `offsec_toolcheck` tool for the UI.
    """
    all_tools = sorted({
        t for c in _TOOLBOX_CATALOG.values() for t in c["tools"]
        if _TOOL_NAME_RE.match(t)
    })
    script = (
        "for t in " + " ".join(all_tools) + "; do "
        "command -v \"$t\" >/dev/null 2>&1 && echo \"OK $t\" || echo \"MISS $t\"; "
        "done"
    )
    installed: set = set()
    reachable = True
    try:
        cmd = ["docker", "exec", _MOBILE_CONTAINER, "bash", "-lc", script]
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
        installed = {
            line[3:].strip()
            for line in result.stdout.splitlines()
            if line.startswith("OK ")
        }
    except Exception:
        reachable = False

    categories: Dict[str, Any] = {}
    total_ok = total = 0
    for cat, meta in _TOOLBOX_CATALOG.items():
        ok = [t for t in meta["tools"] if t in installed]
        miss = [t for t in meta["tools"] if t not in installed]
        total_ok += len(ok)
        total += len(meta["tools"])
        categories[cat] = {
            "installed": ok,
            "missing": miss,
            "enable": meta["enable"],
            "ready": not miss,
            "external": "EXTERNAL" in meta["enable"],
        }
    return {
        "reachable": reachable,
        "summary": (f"{total_ok}/{total} skill tools present in the toolbox"
                    if reachable else "toolbox container unreachable"),
        "installed_count": total_ok,
        "total_count": total,
        "categories": categories,
    }


# ---------------------------------------------------------------------------
# E5 PROXY CHAIN & ACTIVE PROXY WORKER (Settings UI + Campaign Failover)
# ---------------------------------------------------------------------------


class ProxySettingsUpdate(BaseModel):
    mode: Optional[str] = Field(default=None, max_length=32)
    auto_public_sources: Optional[bool] = None
    custom_proxies: Optional[str] = Field(default=None, max_length=32000)
    # A3 policy (optional; omitted = leave unchanged). sticky is tri-state in
    # the file (null = inherit env/default), but the API only sets true/false.
    sticky: Optional[bool] = None
    sticky_ttl_ms: Optional[int] = Field(default=None, ge=60000, le=86400000)
    # Strict admission: only L2-proven exits. Omitted = leave unchanged; the
    # file default (null) stays permissive so new proxies are not blocked.
    require_canary: Optional[bool] = None


@app.get(f"{API_PREFIX}/settings/proxies")
def get_proxy_settings() -> Dict[str, Any]:
    """Return current E5 proxy chain mode, worker progress, and verified usable list."""
    return PROXY_MANAGER.snapshot()


@app.post(f"{API_PREFIX}/settings/proxies")
def save_proxy_settings(req: ProxySettingsUpdate) -> Dict[str, Any]:
    """Save E5 proxy chain configuration (mode, public sources toggle, custom proxies)."""
    try:
        return PROXY_MANAGER.update_config(
            mode=req.mode,
            auto_public_sources=req.auto_public_sources,
            custom_proxies=req.custom_proxies,
            sticky=req.sticky,
            sticky_ttl_ms=req.sticky_ttl_ms,
            require_canary=req.require_canary,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post(f"{API_PREFIX}/settings/proxies/refresh")
def refresh_proxy_pool(wait: bool = Query(default=False)) -> Dict[str, Any]:
    """Trigger the active 3-stage HTTP CONNECT + TLS + Zen API proxy verification worker."""
    if wait:
        PROXY_MANAGER.refresh(force=True)
        return PROXY_MANAGER.snapshot()
    return PROXY_MANAGER.trigger_refresh_async()


_CANARY_SENTINEL = store.DATA_DIR / ".proxy_canary_requested"


@app.post(f"{API_PREFIX}/settings/proxies/canary")
def request_proxy_canary() -> Dict[str, Any]:
    """Ask the broker to run an immediate active canary (L2 POST+SSE / L3)."""
    try:
        _CANARY_SENTINEL.parent.mkdir(parents=True, exist_ok=True)
        _CANARY_SENTINEL.write_text(str(time.time()), encoding="utf-8")
    except OSError as exc:
        raise HTTPException(
            status_code=500, detail=f"Could not request canary: {exc}"
        ) from exc
    return {"requested": True}


# ---------------------------------------------------------------------------
# MCP INTEGRATIONS — operator-configurable external MCP servers (e.g. Burp
# Suite's MCP Server) that opencode should connect to. Persisted to a bind-
# mounted JSON so opencode's apply-settings.sh can merge them into opencode.json
# on (re)start. Auto-apply restarts the opencode container.
# ---------------------------------------------------------------------------
_MCP_INTEGRATIONS_FILE = Path(
    os.getenv(
        "MCP_INTEGRATIONS_FILE",
        str(_REPO_ROOT / "batitong-settings" / "mcp-integrations.json"),
    )
)
_OPENCODE_CONTAINER = os.getenv("OPENCODE_CONTAINER", "opencode")
_HTTP_URL_RE = re.compile(r"^https?://[^\s]{1,300}$")


_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")
_RESERVED_MCP_IDS = {"batitong"}


def _default_integrations() -> Dict[str, Any]:
    return {"servers": []}


def _norm_server(s: Dict[str, Any]) -> Dict[str, Any]:
    transport = s.get("transport") or ("local" if s.get("command") else "remote")
    if transport not in ("remote", "local"):
        transport = "remote"
    return {
        "id": str(s.get("id") or "").strip().lower(),
        "label": str(s.get("label") or s.get("id") or "").strip()[:64],
        "transport": transport,
        "url": str(s.get("url") or "").strip(),
        "command": str(s.get("command") or "").strip(),
        "enabled": bool(s.get("enabled")),
        "scope": str(s.get("scope") or ""),
        "notes": str(s.get("notes") or ""),
    }


def _load_integrations() -> Dict[str, Any]:
    try:
        if _MCP_INTEGRATIONS_FILE.exists():
            data = json.loads(_MCP_INTEGRATIONS_FILE.read_text()) or {}
            if isinstance(data.get("servers"), list):
                return {"servers": [_norm_server(s) for s in data["servers"] if isinstance(s, dict)]}
            # back-compat: old single-Burp schema {"burp": {...}}
            b = data.get("burp")
            if isinstance(b, dict):
                return {"servers": [_norm_server({
                    "id": "burp", "label": "Burp Suite", "transport": "remote",
                    "url": b.get("url"), "enabled": b.get("enabled"), "scope": b.get("scope"),
                })]}
    except Exception:
        pass
    return _default_integrations()


def _sanitize(text: str) -> str:
    return re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", text or "").strip()


class McpServer(BaseModel):
    id: str = Field(..., max_length=32)
    label: str = Field(default="", max_length=64)
    transport: str = Field(default="remote")   # remote (url) | local (command)
    url: str = Field(default="", max_length=300)
    command: str = Field(default="", max_length=500)
    enabled: bool = False
    scope: str = Field(default="", max_length=4000)
    notes: str = Field(default="", max_length=500)


class McpIntegrations(BaseModel):
    servers: List[McpServer] = []


@app.get(f"{API_PREFIX}/settings/mcp-integrations")
def get_mcp_integrations() -> Dict[str, Any]:
    """Return the operator-configured external MCP servers (any number)."""
    return _load_integrations()


@app.post(f"{API_PREFIX}/settings/mcp-integrations")
def put_mcp_integrations(body: McpIntegrations) -> Dict[str, Any]:
    """
    Persist the list of external MCP servers. Validates each entry (unique slug
    id, remote needs http(s) URL, local needs a command). Takes effect only after
    the opencode container is restarted (see the /apply route).
    """
    seen: set = set()
    out: List[Dict[str, Any]] = []
    for s in body.servers:
        sid = s.id.strip().lower()
        if not _ID_RE.match(sid):
            raise HTTPException(status_code=400, detail=f"Invalid MCP id '{s.id}': use a-z 0-9 _ - (max 32).")
        if sid in _RESERVED_MCP_IDS:
            raise HTTPException(status_code=400, detail=f"MCP id '{sid}' is reserved.")
        if sid in seen:
            raise HTTPException(status_code=400, detail=f"Duplicate MCP id '{sid}'.")
        seen.add(sid)
        transport = s.transport if s.transport in ("remote", "local") else "remote"
        url = s.url.strip()
        command = s.command.strip()
        if s.enabled:
            if transport == "remote" and not _HTTP_URL_RE.match(url):
                raise HTTPException(status_code=400, detail=f"MCP '{sid}': remote transport needs an http(s):// URL.")
            if transport == "local" and not command:
                raise HTTPException(status_code=400, detail=f"MCP '{sid}': local transport needs a command.")
        out.append({
            "id": sid,
            "label": _sanitize(s.label) or sid,
            "transport": transport,
            "url": url,
            "command": command,
            "enabled": bool(s.enabled),
            "scope": _sanitize(s.scope),
            "notes": _sanitize(s.notes),
        })
    data = {"servers": out}
    try:
        _MCP_INTEGRATIONS_FILE.parent.mkdir(parents=True, exist_ok=True)
        _MCP_INTEGRATIONS_FILE.write_text(json.dumps(data, indent=2))
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Failed to persist integrations: {exc}")
    return {
        "status": "saved",
        "integrations": data,
        "note": "Apply (restart opencode) to load the MCP change into the running agent.",
    }


@app.post(f"{API_PREFIX}/settings/mcp-integrations/apply")
def apply_mcp_integrations() -> Dict[str, Any]:
    """
    Restart the opencode container so apply-settings.sh regenerates opencode.json
    and merges the configured MCP integrations. The container name is fixed
    (never user-controlled).
    """
    try:
        result = subprocess.run(
            ["docker", "restart", _OPENCODE_CONTAINER],
            capture_output=True, text=True, timeout=90,
        )
        if result.returncode != 0:
            raise HTTPException(
                status_code=502,
                detail=result.stderr.strip() or "docker restart failed",
            )
    except subprocess.TimeoutExpired:
        raise HTTPException(status_code=504, detail="opencode restart timed out")
    return {
        "status": "restarting",
        "message": "opencode is restarting to apply the MCP integration",
    }


def _opencode_mcp_state() -> Optional[Dict[str, bool]]:
    """
    Read the RUNNING opencode.json from inside the opencode container and return
    ``{mcp_id: enabled}`` for every MCP server currently wired into the agent.

    Returns ``None`` when the container is down / config unreadable, so the caller
    can honestly report "not applied yet" instead of a false "not connected".
    """
    try:
        r = subprocess.run(
            ["docker", "exec", _OPENCODE_CONTAINER, "cat",
             "/root/.config/opencode/opencode.json"],
            capture_output=True, text=True, timeout=8,
        )
        if r.returncode != 0:
            return None
        cfg = json.loads(r.stdout)
        mcp = cfg.get("mcp") or {}
        return {
            k: bool(v.get("enabled", True))
            for k, v in mcp.items()
            if isinstance(v, dict)
        }
    except Exception:
        return None


def _probe_remote_mcp(url: str) -> "tuple[bool, str]":
    """
    Probe a remote MCP URL from INSIDE opencode (the real MCP client), so the
    result reflects the exact network path the agent uses (host.docker.internal,
    bridge, etc.). A 2xx/3xx/4xx status means the port is open and answering —
    reachable. Connection-refused / DNS-fail / timeout means unreachable.

    The URL is passed via an env var (never argv/shell) so it cannot inject.
    """
    script = (
        "import os,urllib.request,urllib.error\n"
        "u=os.environ['U']\n"
        "try:\n"
        "  req=urllib.request.Request(u,method='GET',headers={'Accept':'text/event-stream'})\n"
        "  r=urllib.request.urlopen(req,timeout=4)\n"
        "  print('OK',r.status)\n"
        "except urllib.error.HTTPError as e:\n"
        "  print('OK',e.code)\n"
        "except Exception as e:\n"
        "  print('ERR',type(e).__name__)\n"
    )
    try:
        r = subprocess.run(
            ["docker", "exec", "-e", f"U={url}", _OPENCODE_CONTAINER,
             "python3", "-c", script],
            capture_output=True, text=True, timeout=12,
        )
        out = (r.stdout or "").strip()
        parts = out.split()
        if parts and parts[0] == "OK":
            code = parts[1] if len(parts) > 1 else "?"
            return True, f"URL reachable (HTTP {code})"
        err = parts[1] if len(parts) > 1 else (r.stderr.strip()[:80] or "unreachable")
        friendly = {
            "URLError": "connection refused / DNS fail",
            "ConnectionRefusedError": "connection refused",
            "TimeoutError": "timed out",
            "timeout": "timed out",
        }.get(err, err)
        return False, f"unreachable ({friendly})"
    except subprocess.TimeoutExpired:
        return False, "probe timed out"
    except Exception as exc:
        return False, f"probe error: {exc}"


def _probe_local_mcp(command: str) -> "tuple[bool, str]":
    """Verify the local MCP command's binary resolves inside opencode."""
    bin0 = (command.split() or [""])[0]
    if not bin0:
        return False, "no command"
    try:
        r = subprocess.run(
            ["docker", "exec", "-e", f"B={bin0}", _OPENCODE_CONTAINER,
             "sh", "-c", 'command -v "$B"'],
            capture_output=True, text=True, timeout=8,
        )
        if r.returncode == 0 and r.stdout.strip():
            return True, f"command found: {r.stdout.strip()}"
        return False, f"command not found: {bin0}"
    except Exception as exc:
        return False, f"probe error: {exc}"


@app.get(f"{API_PREFIX}/settings/mcp-integrations/status")
def mcp_integrations_status() -> Dict[str, Any]:
    """
    Live connection status for each configured MCP server, so the operator can
    SEE whether an integration (e.g. Burp Suite) is actually wired into the
    running agent and reachable — not merely saved to disk.

    Per server:
      loaded    — present + enabled in the RUNNING opencode.json (Apply took
                  effect and the merge succeeded)
      reachable — for an enabled remote server, its URL answers; for a local
                  server, its command binary resolves — both probed from INSIDE
                  the opencode container (the true MCP client), so the answer
                  reflects the real path the agent would use to reach it.
    """
    servers = _load_integrations()["servers"]
    state = _opencode_mcp_state()          # None => opencode not running
    running = state is not None
    out: List[Dict[str, Any]] = []
    for s in servers:
        sid = s["id"]
        loaded = bool(running and state.get(sid))
        entry: Dict[str, Any] = {
            "id": sid,
            "label": s["label"],
            "transport": s["transport"],
            "enabled": s["enabled"],
            "url": s["url"],
            "command": s["command"],
            "loaded": loaded,
            "reachable": None,
            "detail": "",
        }
        if not s["enabled"]:
            entry["detail"] = "disabled — enable + Save + Apply to load"
        elif not running:
            entry["detail"] = "opencode not running — click Apply to (re)start it"
        elif not loaded:
            entry["detail"] = "saved but not loaded — click Apply to restart opencode"
        elif s["transport"] == "remote":
            ok, detail = _probe_remote_mcp(s["url"])
            if not ok and re.search(r"//(127\.0\.0\.1|localhost)\b", s["url"]):
                detail += (
                    " — note: 127.0.0.1/localhost resolves to the opencode "
                    "container itself, not your host. Use "
                    "host.docker.internal:<port> to reach a service (e.g. Burp) "
                    "running on your machine, then Apply."
                )
            entry["reachable"], entry["detail"] = ok, detail
        else:
            ok, detail = _probe_local_mcp(s["command"])
            entry["reachable"], entry["detail"] = ok, detail
        out.append(entry)
    return {"opencode_running": running, "servers": out}


@app.get(f"{API_PREFIX}/mobile/devices")
def mobile_list_devices() -> List[Dict[str, Any]]:
    """
    List ADB-connected Android devices (emulators + physical USB).
    Runs `adb devices -l` inside the batitong container.
    """
    try:
        result = _adb_run("devices", "-l", timeout=10)
        devices = _parse_adb_devices(result.stdout)
    except Exception as exc:
        # adb not available in toolbox yet — return empty with hint
        return [{"error": str(exc), "hint": "Install android-platform-tools in batitong container"}]

    # Enrich connected devices with root/frida status
    for dev in devices:
        if dev["state"] == "device":
            dev["rooted"] = _check_rooted(dev["serial"])
            dev["frida_ready"] = _check_frida(dev["serial"])
    return devices


@app.get(f"{API_PREFIX}/mobile/packages/{{serial}}")
def mobile_list_packages(
    serial: str, scope: str = Query(default="third-party")
) -> Dict[str, Any]:
    """
    List installed application packages on a device — the candidate targets for
    a mobile assessment. `scope=third-party` (default) returns user-installed
    apps only (the interesting attack surface); `scope=all` includes system
    packages. Runs `adb -s <serial> shell pm list packages [-3]`.
    """
    if not _ADB_SERIAL_RE.match(serial):
        raise HTTPException(status_code=400, detail="Invalid device serial")
    args = ["-s", serial, "shell", "pm", "list", "packages"]
    if scope != "all":
        args.append("-3")
    try:
        result = _adb_run(*args, timeout=15)
    except subprocess.TimeoutExpired:
        raise HTTPException(status_code=504, detail="ADB pm list timed out")
    except Exception as exc:
        return {"serial": serial, "scope": scope, "packages": [], "error": str(exc)}
    packages = sorted(
        {
            line.partition(":")[2].strip()
            for line in result.stdout.splitlines()
            if line.startswith("package:") and line.partition(":")[2].strip()
        }
    )
    return {"serial": serial, "scope": scope, "packages": packages}


@app.get(f"{API_PREFIX}/mobile/screenshot/{{serial}}")
def mobile_screenshot(serial: str) -> StreamingResponse:
    """
    Capture the current screen of the ADB device as a JPEG image.
    Used by the frontend mirror panel for screenshot polling.
    """
    if not _ADB_SERIAL_RE.match(serial):
        raise HTTPException(status_code=400, detail="Invalid device serial")
    try:
        cmd = ["docker", "exec", _MOBILE_CONTAINER, "adb", "-s", serial,
               "exec-out", "screencap", "-p"]
        result = subprocess.run(cmd, capture_output=True, timeout=15)
        if result.returncode != 0:
            raise HTTPException(status_code=502, detail=result.stderr.decode(errors="replace"))
        return StreamingResponse(
            iter([result.stdout]),
            media_type="image/png",
            headers={"Cache-Control": "no-cache, no-store"},
        )
    except subprocess.TimeoutExpired:
        raise HTTPException(status_code=504, detail="ADB screencap timed out")


class MobileInputRequest(BaseModel):
    type: str = Field(..., pattern=r"^(tap|swipe|keyevent|text)$")
    x: Optional[int] = None
    y: Optional[int] = None
    x2: Optional[int] = None
    y2: Optional[int] = None
    duration: Optional[int] = None   # swipe duration ms
    keycode: Optional[int] = None
    text: Optional[str] = None


@app.post(f"{API_PREFIX}/mobile/input/{{serial}}")
def mobile_send_input(serial: str, body: MobileInputRequest) -> Dict[str, Any]:
    """
    Relay a touch / key / text event to the ADB device.
    The frontend sends click coordinates from the mirror canvas.
    """
    if not _ADB_SERIAL_RE.match(serial):
        raise HTTPException(status_code=400, detail="Invalid device serial")

    if body.type == "tap":
        if body.x is None or body.y is None:
            raise HTTPException(status_code=400, detail="tap requires x, y")
        args = ["-s", serial, "shell", "input", "tap", str(body.x), str(body.y)]

    elif body.type == "swipe":
        if None in (body.x, body.y, body.x2, body.y2):
            raise HTTPException(status_code=400, detail="swipe requires x, y, x2, y2")
        dur = str(body.duration or 300)
        args = ["-s", serial, "shell", "input", "swipe",
                str(body.x), str(body.y), str(body.x2), str(body.y2), dur]

    elif body.type == "keyevent":
        if body.keycode is None:
            raise HTTPException(status_code=400, detail="keyevent requires keycode")
        args = ["-s", serial, "shell", "input", "keyevent", str(body.keycode)]

    elif body.type == "text":
        if not body.text:
            raise HTTPException(status_code=400, detail="text requires text field")
        # Escape shell-special characters in the text value
        safe_text = shlex.quote(body.text)
        args = ["-s", serial, "shell", "input", "text", safe_text]

    else:
        raise HTTPException(status_code=400, detail="Unknown input type")

    try:
        result = _adb_run(*args, timeout=10)
        return {"ok": result.returncode == 0, "stderr": result.stderr.strip()}
    except subprocess.TimeoutExpired:
        raise HTTPException(status_code=504, detail="ADB input timed out")


# ===========================================================================
# MOBILE FILE UPLOAD & ANALYSIS — upload an APK/IPA/AAB in the UI, then hand it
# to opencode for a full static + reverse-engineering assessment.
#
# Storage / integration model:
#   - web-api writes the file to  DATA_DIR/uploads/<id>/<file>
#     (host: ./mcp/data/uploads/<id>/<file>).
#   - opencode sees it at  /opt/batitong/mcp/server/data/uploads/<id>/<file>
#     (./mcp/data is bind-mounted into opencode).
#   - the batitong toolbox — where jadx/apktool/frida actually run via the
#     mobile_* MCP tools — sees it at  /uploads/<id>/<file>  (./mcp/data/uploads
#     is bind-mounted to /uploads in the batitong service).
#   POST /mobile/analyze therefore hands the agent the BATITONG path.
# ===========================================================================

_UPLOADS_DIR = store.DATA_DIR / "uploads"
# Path where ./mcp/data/uploads is bind-mounted INSIDE the batitong toolbox
# container (see docker-compose.yml). The mobile_* MCP tools run there.
_MOBILE_UPLOAD_MOUNT = "/uploads"
_UPLOAD_ID_RE = re.compile(r"^[a-f0-9]{16}$")
_MOBILE_EXT = {".apk", ".aab", ".apks", ".xapk", ".ipa"}
_MOBILE_MAX_BYTES = 700 * 1024 * 1024        # 700 MB hard cap
# APK / AAB / IPA are all ZIP containers — reject anything without a ZIP header.
_ZIP_MAGICS = (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")
_UPLOAD_NAME_STRIP = re.compile(r"[^A-Za-z0-9._-]+")


def _safe_upload_name(name: str, ext: str) -> str:
    """Sanitize the original filename to a safe, bounded basename keeping ext."""
    base = os.path.basename(name or "").strip()
    base = _UPLOAD_NAME_STRIP.sub("_", base).strip("._")
    if not base:
        base = "app" + ext
    if not base.lower().endswith(ext):
        base += ext
    if len(base) > 96:
        base = base[: 96 - len(ext)] + ext
    return base


def _cleanup_partial_upload(dest: Path, dest_dir: Path) -> None:
    """Remove a partially-written upload (validation failure / oversize)."""
    for p in (dest, dest_dir):
        try:
            p.unlink() if p.is_file() else p.rmdir()
        except OSError:
            pass


@app.post(f"{API_PREFIX}/mobile/upload")
async def mobile_upload(file: UploadFile = File(...)) -> Dict[str, Any]:
    """
    Upload an Android/iOS app artifact (.apk/.aab/.apks/.xapk/.ipa) for analysis.

    The file is streamed to disk in chunks (bounded by _MOBILE_MAX_BYTES),
    validated by extension AND ZIP magic bytes, and hashed (sha256). A small
    meta.json is written alongside it so POST /mobile/analyze can resolve the
    stored artifact by upload_id. Returns the upload record incl. the path the
    agent uses inside the batitong toolbox (container_path).
    """
    orig = file.filename or ""
    ext = os.path.splitext(orig)[1].lower()
    if ext not in _MOBILE_EXT:
        raise HTTPException(
            status_code=400,
            detail=f"Unsupported file type '{ext or '?'}'. Allowed: "
                   + ", ".join(sorted(_MOBILE_EXT)),
        )

    upload_id = secrets.token_hex(8)
    safe_name = _safe_upload_name(orig, ext)
    dest_dir = _UPLOADS_DIR / upload_id
    try:
        dest_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(dest_dir, 0o700)
    except OSError as exc:
        raise HTTPException(status_code=500, detail=f"Cannot create upload dir: {exc}")
    dest = dest_dir / safe_name

    sha = hashlib.sha256()
    size = 0
    header_checked = False
    try:
        with open(dest, "wb") as out:
            while True:
                chunk = await file.read(1024 * 1024)
                if not chunk:
                    break
                if not header_checked:
                    header_checked = True
                    if not chunk.startswith(_ZIP_MAGICS):
                        out.close()
                        _cleanup_partial_upload(dest, dest_dir)
                        raise HTTPException(
                            status_code=400,
                            detail="Not a valid APK/AAB/IPA (ZIP magic bytes missing).",
                        )
                size += len(chunk)
                if size > _MOBILE_MAX_BYTES:
                    out.close()
                    _cleanup_partial_upload(dest, dest_dir)
                    raise HTTPException(
                        status_code=413,
                        detail=f"File exceeds the {_MOBILE_MAX_BYTES // (1024 * 1024)} MB limit.",
                    )
                sha.update(chunk)
                out.write(chunk)
    except HTTPException:
        raise
    except OSError as exc:
        _cleanup_partial_upload(dest, dest_dir)
        raise HTTPException(status_code=500, detail=f"Failed to store upload: {exc}")
    finally:
        await file.close()

    if size == 0:
        _cleanup_partial_upload(dest, dest_dir)
        raise HTTPException(status_code=400, detail="Empty file.")
    try:
        os.chmod(dest, 0o600)
    except OSError:
        pass

    meta = {
        "upload_id": upload_id,
        "filename": safe_name,
        "original_filename": orig,
        "platform": "ios" if ext == ".ipa" else "android",
        "size": size,
        "sha256": sha.hexdigest(),
        "uploaded_at": datetime.now(timezone.utc).isoformat(),
        "container_path": f"{_MOBILE_UPLOAD_MOUNT}/{upload_id}/{safe_name}",
    }
    try:
        _meta_path = dest_dir / "meta.json"
        _meta_path.write_text(json.dumps(meta, indent=2), encoding="utf-8")
        os.chmod(_meta_path, 0o600)
    except OSError:
        pass  # non-fatal; analyze can still reconstruct the path from the id
    return meta


@app.get(f"{API_PREFIX}/mobile/uploads")
def mobile_list_uploads() -> List[Dict[str, Any]]:
    """List previously uploaded app artifacts (most recent first)."""
    out: List[Dict[str, Any]] = []
    if not _UPLOADS_DIR.exists():
        return out
    for meta_path in _UPLOADS_DIR.glob("*/meta.json"):
        try:
            out.append(json.loads(meta_path.read_text(encoding="utf-8")))
        except (OSError, json.JSONDecodeError):
            continue
    out.sort(key=lambda m: str(m.get("uploaded_at", "")), reverse=True)
    return out


class MobileAnalyzeRequest(BaseModel):
    upload_id: str = Field(..., min_length=16, max_length=16)
    mode: Optional[str] = Field(default="pentest", max_length=32)
    model: Optional[str] = Field(default=None, max_length=128)
    notes: Optional[str] = Field(default=None, max_length=2000)


@app.post(f"{API_PREFIX}/mobile/analyze")
def mobile_analyze(req: MobileAnalyzeRequest) -> Dict[str, Any]:
    """
    Launch an autonomous mobile assessment of a previously-uploaded artifact.

    Resolves the upload by id, builds a mobile-file prompt (SURFACE=mobile with
    the batitong-visible container path) and spawns opencode via the SAME
    launch machinery as POST /launch — so the orchestrator dispatches the mobile
    specialist, creates a campaign, and finalizes a report. The prompt is fully
    server-derived (validated upload_id + sanitized stored filename), so it
    cannot inject host shell commands.
    """
    if not _UPLOAD_ID_RE.match(req.upload_id or ""):
        raise HTTPException(status_code=400, detail="Invalid upload id")

    meta_path = _UPLOADS_DIR / req.upload_id / "meta.json"
    if not meta_path.exists():
        raise HTTPException(
            status_code=404,
            detail="Upload not found — upload the APK/IPA first.",
        )
    try:
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        raise HTTPException(status_code=500, detail="Corrupt upload metadata.")

    if not _LAUNCH_SCRIPT.exists():
        raise HTTPException(status_code=503, detail="Launch script not available")

    mode = (req.mode or "pentest").strip().lower().replace("-", "_")
    if mode not in _MODE_AGENT:
        mode = "pentest"

    filename = str(meta.get("filename", "app"))
    platform = str(meta.get("platform", "android"))
    sha = str(meta.get("sha256", ""))
    container_path = str(
        meta.get("container_path")
        or f"{_MOBILE_UPLOAD_MOUNT}/{req.upload_id}/{filename}"
    )

    if platform == "ios":
        static_line = (
            f'Run mobile_ios_static("{container_path}") for iOS static triage '
            "(Info.plist, ATS exceptions, embedded secrets, binary strings). "
            "iOS is STATIC-ONLY in this environment."
        )
    else:
        static_line = (
            f'Run mobile_static_analysis("{container_path}"): aapt badging + '
            "jadx/apktool decompile, then grep the decompiled sources for secrets, "
            "API keys, tokens, backend URLs and Firebase config."
        )

    prompt = (
        f'TARGET: {filename}  MODE="{mode}"  SURFACE=mobile\n'
        f"MOBILE APP FILE ({platform.upper()}) — ALREADY uploaded to the batitong "
        f"toolbox; DO NOT download or fetch it from any app store: {container_path}\n"
        f"SHA256: {sha}\n"
        "This is a LOCAL mobile application artifact assessment — there is NO "
        "network host to scan. Immediately dispatch the mobile specialist (skip "
        "host recon). " + static_line + " Then reverse it DEEPLY: enumerate "
        "hardcoded secrets / API keys / tokens, backend base URLs, Firebase config, "
        "exported components (activity / service / receiver / provider), deep-link "
        "schemes, WebView bridges (addJavascriptInterface), cleartext-traffic + "
        "network-security-config, debuggable / allowBackup flags, certificate "
        "pinning, and native lib/*.so / JNI code (load the reverse-engineering "
        "skill for native binaries). Load the android-offsec and "
        "apk-redteam-pipeline skills for battle-tested decompilation, secret / "
        "endpoint mining and exploitation depth. Convert every issue into "
        "decompiled / device-side evidence and push it via dashboard_push_finding."
    )

    notes = (req.notes or "").replace('"', "").replace("\r", " ").replace("\n", " ").strip()
    if notes:
        prompt += f"\nOPERATOR NOTES: {notes}"

    launch_id, pid = _spawn_launch(prompt, model=req.model)
    return {
        "status": "starting",
        "launch_id": launch_id,
        "pid": pid,
        "prompt": prompt,
        "upload_id": req.upload_id,
        "message": f"Mobile analysis launched for {filename}. Watch Campaigns for the new session.",
    }


@app.websocket(f"{API_PREFIX}/mobile/logcat/{{serial}}")
async def mobile_logcat_ws(websocket: WebSocket, serial: str,
                           tag: str = Query(default=""),
                           level: str = Query(default="V")):
    """
    Stream adb logcat output to the browser in real time.
    Query params: ?tag=MyApp&level=D (optional filter)
    """
    if not _ADB_SERIAL_RE.match(serial):
        await websocket.close(code=4000)
        return

    await websocket.accept()

    if not _token_valid(websocket.query_params.get("token")):
        await websocket.send_text("[error] Authentication required")
        await websocket.close(code=4401)
        return

    cmd = ["docker", "exec", _MOBILE_CONTAINER, "adb", "-s", serial, "logcat"]
    if tag:
        # e.g. tag=MyApp level=D → filter "MyApp:D *:S"
        safe_tag = re.sub(r"[^A-Za-z0-9_.-]", "", tag)[:64]
        safe_level = level[0].upper() if level else "V"
        cmd += [f"{safe_tag}:{safe_level}", "*:S"]

    proc: Optional[asyncio.subprocess.Process] = None
    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL,
        )
        assert proc.stdout
        while True:
            line = await asyncio.wait_for(proc.stdout.readline(), timeout=30)
            if not line:
                break
            await websocket.send_text(line.decode(errors="replace").rstrip())
    except (WebSocketDisconnect, asyncio.TimeoutError):
        pass
    except Exception as exc:
        try:
            await websocket.send_text(f"[error] {exc}")
        except Exception:
            pass
    finally:
        if proc and proc.returncode is None:
            proc.kill()
        try:
            await websocket.close()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# Entrypoint
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host=HOST, port=PORT)
