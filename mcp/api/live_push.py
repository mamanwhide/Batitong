"""
Batitong Dashboard — Live Push Module

Provides real-time incremental data push during a pentest campaign.
The LLM calls these functions via MCP tools as it discovers things.

Flow during a live pentest:
    1. init_live_campaign()   — called once at start
    2. push_finding()         — called each time a vuln is found
    3. push_infra_node()      — called each time an infra node is mapped
    4. finalize_campaign()    — called once at the end

Each call writes JSON to disk immediately so the API serves fresh data.
"""

import base64
import json
import math
import re
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

# OpenCode >= 1.17 (official binary) writes its session store to opencode.db.
# The legacy fork dev-build used opencode-dev.db; pointing here made sub-agent
# detection silently fail (is_subagent always False, agents_dispatched empty).
_OPENCODE_DB = Path.home() / ".local" / "share" / "opencode" / "opencode.db"
_OPENCODE_DB_LEGACY = Path.home() / ".local" / "share" / "opencode" / "opencode-dev.db"


def _opencode_db_path() -> Optional[Path]:
    """Return the active opencode session DB, preferring the official binary's
    opencode.db and falling back to the legacy dev DB if only that exists."""
    if _OPENCODE_DB.exists():
        return _OPENCODE_DB
    if _OPENCODE_DB_LEGACY.exists():
        return _OPENCODE_DB_LEGACY
    return None


def _is_subagent_session(session_id: str) -> bool:
    """Return True if this session is a sub-agent (has a parent_id in opencode DB).

    Strategy: build a set of 8-char hex fragments from all sub-agent session IDs,
    then check if session_id appears in that set.
    """
    db_path = _opencode_db_path()
    if db_path is None:
        return False
    try:
        conn = sqlite3.connect(str(db_path), timeout=2)
        cur = conn.execute(
            "SELECT id FROM session WHERE parent_id IS NOT NULL"
        )
        subagent_sessions = [r[0] for r in cur.fetchall()]
        conn.close()

        for sid in subagent_sessions:
            clean = sid.replace("ses_", "").replace("-", "")
            # Generate all 8-char windows and check for match
            for i in range(len(clean) - 7):
                if clean[i:i + 8] == session_id:
                    return True
    except Exception:
        pass
    return False


def _find_parent_campaign_id(session_id: str) -> Optional[str]:
    """
    For a sub-agent session, find the campaign_id of the parent session.
    Returns the parent campaign_id string, or None if not found.

    Strategy: look up the parent session_id from the DB, then find a campaign
    whose session_id matches an 8-char fragment of the parent session.
    """
    if not _OPENCODE_DB.exists():
        return None
    try:
        conn = sqlite3.connect(str(_OPENCODE_DB), timeout=2)
        # Find the parent session_id for this sub-agent session
        cur = conn.execute(
            "SELECT parent_id FROM session WHERE parent_id IS NOT NULL"
        )
        all_parent_ids = [r[0] for r in cur.fetchall()]
        conn.close()

        # Build set of 8-char fragments for this session_id to find its parent row
        # Then find which parent_id corresponds to our session_id
        conn = sqlite3.connect(str(_OPENCODE_DB), timeout=2)
        cur = conn.execute(
            "SELECT id, parent_id FROM session WHERE parent_id IS NOT NULL"
        )
        rows = cur.fetchall()
        conn.close()

        parent_session_id = None
        for (sid, pid) in rows:
            clean_sid = sid.replace("ses_", "").replace("-", "")
            for i in range(len(clean_sid) - 7):
                if clean_sid[i:i + 8] == session_id:
                    parent_session_id = pid
                    break
            if parent_session_id:
                break

        if not parent_session_id:
            return None

        # Clean the parent session id to get 8-char fragment
        clean_parent = parent_session_id.replace("ses_", "").replace("-", "")
        parent_fragments = {clean_parent[i:i+8] for i in range(len(clean_parent) - 7)}

    except Exception:
        return None

    # Search all campaigns for one whose session_id matches a parent fragment
    from api.json_storage import load_campaigns
    for campaign in load_campaigns():
        camp_session = str(campaign.get("session_id", ""))
        if camp_session in parent_fragments:
            return campaign.get("id")

    return None

from api.json_storage import (
    INFRASTRUCTURE_DIR,
    VULNERABILITIES_DIR,
    REPORTS_DIR,
    ARTIFACTS_DIR,
    ARTIFACT_EXT_MIME,
    ARTIFACT_MAX_BYTES,
    safe_artifact_token,
    load_project,
    load_target,
    save_project,
    save_target,
    save_campaign,
    load_campaign,
    find_target_by_host_or_ip,
    find_project_by_target_id,
    _read_json,
    _write_json,
)


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _today_compact() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%d")


def _time_compact() -> str:
    return datetime.now(timezone.utc).strftime("%H%M")


def _safe_slug(value: str) -> str:
    return (
        str(value or "")
        .strip()
        .lower()
        .replace(" ", "_")
        .replace("/", "_")
        .replace("\\", "_")
        .replace(":", "_")
        .replace(".", "_")
    )


def _normalize_port_entry(port: Any) -> Dict[str, Any]:
    if isinstance(port, dict):
        return {
            "port": port.get("port") or port.get("number") or port.get("value"),
            "protocol": str(port.get("protocol", "tcp")).strip().lower(),
            "service": port.get("service") or port.get("name") or "",
            "product": port.get("product") or "",
            "version": port.get("version") or "",
            # Optional: a service node on a subdomain must not be collapsed onto
            # the apex target as a duplicate 443 entry.
            "host": str(port.get("host") or "").strip().lower(),
        }

    return {
        "port": port,
        "protocol": "tcp",
        "service": "",
        "product": "",
        "version": "",
        "host": "",
    }


def _normalize_technology_entry(tech: Any) -> Dict[str, Any]:
    if isinstance(tech, dict):
        return {
            "name": tech.get("name") or tech.get("product") or tech.get("technology") or "unknown",
            "version": tech.get("version") or "",
            "category": tech.get("category") or tech.get("type") or "technology",
        }

    return {
        "name": str(tech),
        "version": "",
        "category": "technology",
    }


def _build_stack_nodes(
    campaign_id: str,
    project_id: str,
    target_id: str,
    target_host: str,
    target_ip: str,
    os_info: str,
    ports: List[Dict[str, Any]],
    technologies: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    nodes: List[Dict[str, Any]] = []

    target_node_id = f"target_{target_id}"
    target_label = target_host or target_ip or target_id

    nodes.append({
        "id": target_node_id,
        "node_type": "target",
        "label": target_label,
        "title": target_label,
        "host": target_host,
        "ip": target_ip,
        "campaign_id": campaign_id,
        "project_id": project_id,
        "target_id": target_id,
    })

    if os_info:
        nodes.append({
            "id": f"os_{target_id}_{_safe_slug(os_info)}",
            "node_type": "os",
            "label": os_info,
            "title": os_info,
            "value": os_info,
            "parent_node_id": target_node_id,
            "campaign_id": campaign_id,
            "project_id": project_id,
            "target_id": target_id,
        })

    for port_entry in ports or []:
        p = _normalize_port_entry(port_entry)
        if p["port"] in (None, ""):
            continue

        service_label = f'{p["port"]}/{p["protocol"]}'
        if p["service"]:
            service_label += f' - {p["service"]}'

        nodes.append({
            "id": f'svc_{target_id}_{p["port"]}_{p["protocol"]}',
            "node_type": "service",
            "label": service_label,
            "title": service_label,
            "port": p["port"],
            "protocol": p["protocol"],
            "service": p["service"],
            "product": p["product"],
            "version": p["version"],
            "parent_node_id": target_node_id,
            "campaign_id": campaign_id,
            "project_id": project_id,
            "target_id": target_id,
        })

    for tech_entry in technologies or []:
        t = _normalize_technology_entry(tech_entry)
        tech_label = t["name"] if not t["version"] else f'{t["name"]} {t["version"]}'
        nodes.append({
            "id": f'tech_{target_id}_{_safe_slug(t["name"])}_{_safe_slug(t["version"])}',
            "node_type": "technology",
            "label": tech_label,
            "title": tech_label,
            "name": t["name"],
            "version": t["version"],
            "category": t["category"],
            "parent_node_id": target_node_id,
            "campaign_id": campaign_id,
            "project_id": project_id,
            "target_id": target_id,
        })

    return nodes


def _merge_unique_ports(existing_ports: Optional[List[Dict[str, Any]]], new_ports: Optional[List[Dict[str, Any]]]) -> List[Dict[str, Any]]:
    merged: List[Dict[str, Any]] = []
    seen = set()

    for source in (existing_ports or [], new_ports or []):
        for port in source if isinstance(source, list) else []:
            normalized = _normalize_port_entry(port)
            key = (
                normalized.get("host"),
                normalized.get("port"),
                normalized.get("protocol"),
                normalized.get("service"),
                normalized.get("product"),
                normalized.get("version"),
            )
            if normalized.get("port") in (None, "") or key in seen:
                continue
            seen.add(key)
            merged.append(normalized)

    return merged


def _merge_unique_technologies(existing_technologies: Optional[List[Dict[str, Any]]], new_technologies: Optional[List[Dict[str, Any]]]) -> List[Dict[str, Any]]:
    merged: List[Dict[str, Any]] = []
    seen = set()

    for source in (existing_technologies or [], new_technologies or []):
        for tech in source if isinstance(source, list) else []:
            normalized = _normalize_technology_entry(tech)
            key = (normalized.get("name"), normalized.get("version"), normalized.get("category"))
            if key in seen:
                continue
            seen.add(key)
            merged.append(normalized)

    return merged


def _sync_target_metadata_from_node(campaign: Dict[str, Any], node: Dict[str, Any]) -> None:
    target_id = campaign.get("target_id")
    if not target_id:
        return

    target = load_target(target_id)
    if not target:
        return

    node_type = str(node.get("node_type", "")).strip().lower()
    updated = False

    if node_type == "service":
        merged_ports = _merge_unique_ports(
            target.get("ports"),
            [{
                "port": node.get("port"),
                "protocol": node.get("protocol", "tcp"),
                "service": node.get("service") or node.get("label") or "",
                "product": node.get("product") or "",
                "version": node.get("version") or "",
                "host": node.get("host") or "",
            }],
        )
        if merged_ports != target.get("ports", []):
            target["ports"] = merged_ports
            updated = True
        # A service node often carries the stack fingerprint in `technology`
        # (e.g. "Next.js", "Go (REST API)", "nginx"). It used to be ignored
        # unless the agent also pushed a separate node_type=technology node,
        # leaving target.technologies empty and the coverage oracle blind.
        tech_value = str(node.get("technology") or "").strip()
        if tech_value:
            merged_techs = _merge_unique_technologies(
                target.get("technologies"),
                [{
                    "name": tech_value,
                    "version": node.get("version") or "",
                    "category": node.get("category") or "technology",
                }],
            )
            if merged_techs != target.get("technologies", []):
                target["technologies"] = merged_techs
                updated = True

    elif node_type == "technology":
        merged_techs = _merge_unique_technologies(
            target.get("technologies"),
            [{
                "name": node.get("name") or node.get("label") or node.get("title") or "unknown",
                "version": node.get("version") or "",
                "category": node.get("category") or "technology",
            }],
        )
        if merged_techs != target.get("technologies", []):
            target["technologies"] = merged_techs
            updated = True

    elif node_type == "os":
        os_value = str(node.get("value") or node.get("label") or node.get("title") or "").strip()
        if os_value and os_value != str(target.get("os", "")).strip():
            target["os"] = os_value
            updated = True

    if updated:
        target["last_seen"] = _now_iso()
        save_target(target)


def _normalize_campaign_status(status: str) -> str:
    normalized = str(status or "completed").strip().lower()
    aliases = {
        "cancelled": "aborted",
        "canceled": "aborted",
        "abort": "aborted",
        "done": "completed",
        "finish": "completed",
        "finished": "completed",
    }
    return aliases.get(normalized, normalized)


# A campaign in any of these states has been FINALIZED and no longer accepts new
# findings. `partial` is the honest terminal state for a run that crashed/aborted
# but still preserved findings + a report (see finalize_campaign). The push guard
# below rejects late writes from sub-agents that outlived the orchestrator so a
# closed campaign's finding count can never grow after finalize.
_TERMINAL_CAMPAIGN_STATUSES = {"completed", "failed", "aborted", "partial"}


# -----------------------------------------------------------------------
# Finding lifecycle + Exploitation-Verification Gate
# -----------------------------------------------------------------------
#
# A finding's status is a claim about DEMONSTRATED impact. The gate below is the
# single server-side authority that keeps that claim honest: a crash is not an
# exploit, "exploited" requires an objective artifact, and no finding may claim
# more than its engagement mode allows.
#
#   suspected      real lead, impact NOT yet demonstrated (severity capped low)
#   confirmed      impact demonstrated with request + response evidence
#   exploited      attacker objective achieved (session/data/command output)
#   post_exploited privesc / lateral / collection reached (RED TEAM only)
#   cleaned_up     post-exploitation artifacts removed, engagement closed
#
LIFECYCLE: List[str] = ["suspected", "confirmed", "exploited", "post_exploited", "cleaned_up"]
_STATUS_RANK: Dict[str, int] = {s: i for i, s in enumerate(LIFECYCLE)}

# Legacy / loose spellings mapped onto the canonical lifecycle.
_STATUS_ALIASES: Dict[str, str] = {
    "unconfirmed": "suspected",
    "suspect": "suspected",
    "lead": "suspected",
    "confirm": "confirmed",
    "confirmed_signal": "confirmed",
    "exploit": "exploited",
    "exploited_signal": "exploited",
    "post-exploited": "post_exploited",
    "postexploited": "post_exploited",
    "post_exploitation": "post_exploited",
    "cleaned-up": "cleaned_up",
    "cleanedup": "cleaned_up",
    "cleaned": "cleaned_up",
    "cleanup": "cleaned_up",
}

# Exploitation ceiling per engagement mode — the highest status a finding may
# reach. Pentest stops at a safe proof (exploited). Bug-bounty may run BOUNDED
# post-exploitation to demonstrate business impact (post_exploited) but never
# real exfiltration or persistence. Only red team runs the full kill chain with
# cleanup (cleaned_up).
_MODE_CEILING: Dict[str, str] = {
    "pentest": "exploited",
    "bugbounty": "post_exploited",
    "bug_bounty": "post_exploited",
    "redteam": "cleaned_up",
    "red_team": "cleaned_up",
}

# Canonical, mode-adaptive report label. MUST stay in sync with the frontend
# report renderer (frontend/src/components/reports/ProfessionalReport.tsx ->
# MODE_META.label) so the stored markdown snapshot and the on-screen structured
# report can never title the SAME engagement differently (issue-B #6).
_MODE_REPORT_LABEL: Dict[str, str] = {
    "pentest": "Penetration Test",
    "redteam": "Red Team Engagement",
    "bugbounty": "Bug Bounty Assessment",
}

# Legacy default methodology string kept ONLY to detect+upgrade old campaigns.
_LEGACY_METHODOLOGY = "ISO 27001 / NIST SP 800-115 / MITRE ATT&CK"

# International professional testing standards applied per engagement mode. Kept
# deliberately broad so the deliverable is not limited to ISO 27001 / NIST
# 800-115 / MITRE ATT&CK, but also cites OWASP WSTG v4.2, OWASP MASTG v2, ASVS,
# PTES, TIBER-EU and CWE where they apply.
_METHODOLOGY_FRAMEWORKS: Dict[str, List[str]] = {
    "pentest": [
        "OWASP Web Security Testing Guide (WSTG) v4.2",
        "OWASP Application Security Verification Standard (ASVS) v4.0.3",
        "OWASP API Security Top 10 (2023)",
        "OWASP Mobile Application Security Testing Guide (MASTG) v2 and MASVS v2 (mobile scope)",
        "PTES (Penetration Testing Execution Standard)",
        "NIST SP 800-115",
        "OSSTMM v3",
        "MITRE ATT&CK (Enterprise)",
        "ISO/IEC 27001:2022 Annex A control mapping",
        "CWE and the CWE Top 25",
    ],
    "bugbounty": [
        "OWASP Web Security Testing Guide (WSTG) v4.2",
        "OWASP Top 10 (2021)",
        "OWASP API Security Top 10 (2023)",
        "OWASP Mobile Application Security Testing Guide (MASTG) v2 and MASVS v2 (mobile scope)",
        "CWE and the CWE Top 25",
        "CVSS v3.1 severity scoring",
        "Program policy and scope rules (authoritative for in and out of scope)",
    ],
    "redteam": [
        "MITRE ATT&CK (Enterprise) tactics and techniques",
        "TIBER-EU (threat-intelligence-based ethical red teaming)",
        "NIST SP 800-115",
        "Lockheed Martin Cyber Kill Chain",
        "OWASP Web Security Testing Guide (WSTG) v4.2 (web attack surface)",
        "OWASP Mobile Application Security Testing Guide (MASTG) v2 (mobile scope)",
        "ISO/IEC 27001:2022 Annex A control mapping",
    ],
}

_METHODOLOGY_SHORT: Dict[str, str] = {
    "pentest": "OWASP WSTG v4.2 / ASVS / PTES / NIST SP 800-115 / MITRE ATT&CK / ISO 27001",
    "bugbounty": "OWASP WSTG v4.2 / OWASP Top 10 / OWASP API Top 10 / CWE / CVSS 3.1",
    "redteam": "MITRE ATT&CK / TIBER-EU / NIST SP 800-115 / OWASP WSTG v4.2 / Cyber Kill Chain",
}


def _methodology_for_mode(mode: str) -> str:
    """Compact, mode-appropriate standards label for the report header."""
    return _METHODOLOGY_SHORT.get(
        _normalize_engagement_mode(mode), _METHODOLOGY_SHORT["pentest"])


def _resolve_methodology(campaign_methodology: Any, mode: str) -> str:
    """Keep a caller-supplied methodology verbatim, but upgrade an empty or the
    legacy default to the broader, mode-aware professional standards set."""
    stored = str(campaign_methodology or "").strip()
    if not stored or stored == _LEGACY_METHODOLOGY:
        return _methodology_for_mode(mode)
    return stored


def _humanize_dashes(text: str) -> str:
    """Replace typographic em/en dashes with plain, human punctuation so the
    generated report reads naturally and contains no em-dash characters.

    - a spaced em/en dash used as an aside or connector becomes a comma;
    - any remaining em dash becomes a spaced hyphen and an en dash a plain
      hyphen (e.g. numeric ranges) so no information is lost.
    """
    if not text:
        return text
    text = re.sub(r"\s*[\u2014\u2013]\s+", ", ", text)
    text = re.sub(r"\s+[\u2014\u2013]\s*", ", ", text)
    text = text.replace("\u2014", " - ").replace("\u2013", "-")
    return text

# Categories that describe a crash / error signal rather than achieved impact.
_CRASH_CATEGORIES = {"dos", "dos_signal", "denial_of_service", "error_based_confirmation", "crash"}
_CRASH_STATUS_RE = None  # compiled lazily below


def _normalize_engagement_mode(mode: Any) -> str:
    m = str(mode or "pentest").strip().lower().replace("-", "_")
    aliases = {"pt": "pentest", "wapt": "pentest", "bb": "bugbounty", "bug_bounty": "bugbounty",
               "rt": "redteam", "red_team": "redteam", "offsec": "redteam"}
    m = aliases.get(m, m)
    if m not in {"pentest", "bugbounty", "redteam"}:
        return "pentest"
    return m


def _roe_for_mode(mode: str) -> Dict[str, Any]:
    """Rules of Engagement derived from the engagement mode (exploitation ceiling)."""
    mode = _normalize_engagement_mode(mode)
    base = {
        "engagement_mode": mode,
        "exploitation_ceiling": _MODE_CEILING.get(mode, "exploited"),
        "post_exploitation_allowed": mode in ("redteam", "bugbounty"),
        "data_exfiltration_allowed": mode == "redteam",
        "require_canary_data": True,          # never exfiltrate real PII — use markers
        "require_cleanup": mode in ("redteam", "bugbounty"),  # remove any post-ex artifacts
        "require_audit_log": True,
        # Pentest/bugbounty never authorize destructive actions; redteam may use
        # them only with explicit written authorization (matches the mode prompt).
        "destructive_actions": (
            "requires_explicit_written_authorization" if mode == "redteam" else "forbidden"
        ),
    }
    if mode == "redteam":
        base["notes"] = (
            "Full kill chain authorized: initial access -> privesc -> lateral -> "
            "collection -> bounded exfil (canary/marker data only) -> cleanup. "
            "Destructive actions still require explicit written authorization."
        )
    elif mode == "bugbounty":
        base["notes"] = (
            "Bug-bounty with BOUNDED post-exploitation to demonstrate business "
            "impact: after a working exploit, take ONE minimal impact-proving step "
            "(e.g. read a single other-tenant record, show admin-only data, prove "
            "cross-account access) and STOP. No real data exfiltration, no lateral "
            "movement across infrastructure, no persistence. Canary/marker data only, "
            "clean up any artifact, respect program OUT-of-scope and EXCLUDE rules."
        )
    else:
        base["notes"] = (
            "Pentest / WAPT: confirm and safely demonstrate impact with bounded "
            "proof (e.g. one redacted record / a single session). Stop before "
            "post-exploitation, exfiltration, or persistence."
        )
    return base


def _normalize_finding_status(status: Any) -> str:
    s = str(status or "suspected").strip().lower().replace(" ", "_")
    s = _STATUS_ALIASES.get(s, s)
    return s if s in _STATUS_RANK else "suspected"


def _response_is_crash(raw_response: str) -> bool:
    """True if the raw response's status line is a 5xx / connection error."""
    import re as _re
    text = (raw_response or "").strip()
    if not text:
        return False
    head = text[:400].lower()
    if _re.search(r"http/\d(?:\.\d)?\s+5\d\d\b", head):
        return True
    return any(tok in head for tok in (
        "500 internal server error", "502 bad gateway", "503 service unavailable",
        "504 gateway timeout", "connection reset", "connection refused",
        "empty reply from server",
    ))


def _has_objective_artifact(finding: Dict[str, Any]) -> bool:
    """
    True when the finding carries proof that an attacker OBJECTIVE was achieved:
    extracted data, a captured screenshot, or a non-empty execution/proof log.
    A bare request/response pair is evidence of a *lead*, not of an objective.
    """
    ev = finding.get("evidence") or {}
    extracted = ev.get("extracted_data")
    if extracted not in (None, "", [], {}):
        return True
    if any(str(s).strip() for s in (ev.get("screenshots") or [])):
        return True
    if any(str(l).strip() for l in (ev.get("logs") or [])):
        return True
    return False


def _has_request_response(finding: Dict[str, Any]) -> bool:
    ev = finding.get("evidence") or {}
    has_req = bool(str(ev.get("raw_request") or "").strip())
    has_resp = bool(str(ev.get("raw_response") or "").strip())
    has_logs = any(str(l).strip() for l in (ev.get("logs") or []))
    has_cmds = any(str(c).strip() for c in (ev.get("commands") or []))
    # Confirmation requires a reproducible request AND its response, OR a
    # command + captured proof log when the finding is not HTTP-based.
    return (has_req and has_resp) or (has_cmds and has_logs)


# ── CVSS 3.1 base-score computation (deterministic, spec-exact) ──────────
# Official metric weights. Used to reconcile an agent-supplied cvss_score
# against the score its OWN vector actually implies — closing the gap seen in
# real reports where a finding claimed 9.1 while its vector computed to 5.3.
_CVSS_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
_CVSS_AC = {"L": 0.77, "H": 0.44}
_CVSS_PR_U = {"N": 0.85, "L": 0.62, "H": 0.27}   # scope Unchanged
_CVSS_PR_C = {"N": 0.85, "L": 0.68, "H": 0.50}   # scope Changed
_CVSS_UI = {"N": 0.85, "R": 0.62}
_CVSS_CIA = {"N": 0.0, "L": 0.22, "H": 0.56}


def _cvss_roundup(value: float) -> float:
    """CVSS 3.1 Roundup: smallest number to one decimal place >= value."""
    int_input = int(round(value * 100000))
    if int_input % 10000 == 0:
        return int_input / 100000.0
    return (math.floor(int_input / 10000.0) + 1) / 10.0


def _cvss_base_from_vector(vector: Any) -> Optional[float]:
    """Compute the CVSS 3.1 BASE score from a vector string, or None if the
    vector lacks a complete/parseable base group (AV/AC/PR/UI/S/C/I/A)."""
    text = str(vector or "").strip().upper()
    if not text or ":" not in text:
        return None
    metrics: Dict[str, str] = {}
    for token in text.split("/"):
        if ":" in token:
            k, _, val = token.partition(":")
            metrics[k.strip()] = val.strip()
    try:
        av = _CVSS_AV[metrics["AV"]]
        ac = _CVSS_AC[metrics["AC"]]
        ui = _CVSS_UI[metrics["UI"]]
        scope_changed = metrics["S"] == "C"
        pr = (_CVSS_PR_C if scope_changed else _CVSS_PR_U)[metrics["PR"]]
        conf = _CVSS_CIA[metrics["C"]]
        integ = _CVSS_CIA[metrics["I"]]
        avail = _CVSS_CIA[metrics["A"]]
    except KeyError:
        return None

    isc_base = 1.0 - ((1.0 - conf) * (1.0 - integ) * (1.0 - avail))
    if scope_changed:
        impact = 7.52 * (isc_base - 0.029) - 3.25 * ((isc_base - 0.02) ** 15)
    else:
        impact = 6.42 * isc_base
    exploitability = 8.22 * av * ac * pr * ui
    if impact <= 0:
        return 0.0
    raw = 1.08 * (impact + exploitability) if scope_changed else (impact + exploitability)
    return _cvss_roundup(min(raw, 10.0))


# ── Known-benign / public-by-design behaviors (hardening hygiene) ────────
# Matching ANY signature (against lowercased title+category+endpoint) marks a
# finding as hygiene, not demonstrated impact. Kept intentionally NARROW.
_BENIGN_SIGNATURES = (
    "wp-cron.php",
    "rest api namespace",
    "namespaces exposed",
    "rest api index",
    "readme.html",
    "generator meta",
    "x-powered-by",
    "server version banner",
    "robots.txt",
)


def _looks_benign(finding: Dict[str, Any]) -> bool:
    hay = " ".join(
        str(finding.get(k, "")) for k in ("title", "category", "endpoint", "url")
    ).lower()
    return any(sig in hay for sig in _BENIGN_SIGNATURES)


# ── Reachability / freshness signals (integrity: impact must be demonstrated
#    against a LIVE target THIS run, not carried over from prior intel) ──────
_AVAILABILITY_CATEGORIES = {
    "infrastructure_availability", "availability", "uptime",
    "dos", "dos_signal", "denial_of_service",
}
_UNREACHABLE_SIGNALS = (
    "no dns records", "dns not resolving", "does not resolve", "not resolve via dns",
    "nxdomain", "connection timeout", "connect-timeout", "connection refused",
    "connection reset", "could not resolve host", "no such host",
    "name or service not known", "empty reply from server", "no route to host",
    "network is unreachable", "no subdomains found", "no certificates found",
    "completely offline", "infrastructure offline", "no web services",
    "target appears to have been decommissioned", "has been taken offline",
)
_PRIOR_IMPORT_SIGNALS = (
    "prior finding", "previous assessment", "previous run", "from campaign camp_",
    "in campaign camp_", "last assessment", "re-imported", "prior intelligence",
    "confirmed in camp_", "exploited in campaign",
)


def _finding_text_blob(finding: Dict[str, Any]) -> str:
    ev = finding.get("evidence") if isinstance(finding.get("evidence"), dict) else {}
    parts = [str(finding.get("title") or ""), str(finding.get("description") or ""),
             str(finding.get("endpoint") or "")]
    for k in ("raw_response", "raw_request", "logs", "extracted_data", "explanation"):
        v = ev.get(k)
        if isinstance(v, list):
            v = " ".join(str(x) for x in v)
        parts.append(str(v or ""))
    for k in ("evidence_logs", "evidence_explanation", "raw_response",
              "evidence_extracted_data"):
        parts.append(str(finding.get(k) or ""))
    return " ".join(parts).lower()


def _evidence_shows_unreachable(finding: Dict[str, Any]) -> bool:
    """True when the finding's own evidence indicates the target was offline /
    unresolvable / unreachable during this run."""
    return any(sig in _finding_text_blob(finding) for sig in _UNREACHABLE_SIGNALS)


def _looks_prior_import(finding: Dict[str, Any]) -> bool:
    """True when the finding is carried over from cross-run memory rather than
    (re-)demonstrated this engagement."""
    ev = finding.get("evidence") if isinstance(finding.get("evidence"), dict) else {}
    hay = " ".join((
        str(finding.get("title") or ""),
        str(ev.get("explanation") or ""),
        str(finding.get("evidence_explanation") or ""),
    )).lower()
    return any(sig in hay for sig in _PRIOR_IMPORT_SIGNALS)


def _has_fresh_success(finding: Dict[str, Any]) -> bool:
    """A 2xx status line in the raw response proves a LIVE interaction succeeded
    this run — the freshness signal that separates a re-exploit from a re-import."""
    ev = finding.get("evidence") if isinstance(finding.get("evidence"), dict) else {}
    raw = str(ev.get("raw_response") or finding.get("raw_response") or "").lower()
    return re.search(r"http/\d(?:\.\d)?\s+2\d\d\b", raw) is not None


# ---------------------------------------------------------------------------
# AUTH PROOF — an authentication finding (bypass / valid-or-default account /
# obtained session) only earns 'confirmed'+ when the evidence proves the login
# ACTUALLY authenticated. The classic false positive is a 3xx redirect BACK to
# the login page (or valid:false / 401) mis-read as a successful login.
# ---------------------------------------------------------------------------
_AUTH_CATEGORIES = {
    "authentication_bypass", "auth_bypass", "authentication",
    "authentication_misconfiguration", "broken_authentication",
    "valid_accounts", "default_credentials", "default_creds",
    "weak_credentials", "weak_password", "credential_stuffing",
    "credentials", "login", "sso",
}
_AUTH_TITLE_RE = re.compile(
    r"\b(?:log[\s-]?in|sign[\s-]?in|admin:admin|default cred|valid account|"
    r"auth(?:entication)? bypass|credential|password)\b", re.IGNORECASE)
# A login attempt that DID NOT authenticate.
_AUTH_FAIL_RE = re.compile(
    r"location:\s*\S*/(?:auth/|account/|users/)?(?:log[\s-]?in|sign[\s-]?in|"
    r"signin|sign_in|login\.php|login\.aspx)\b"
    r'|"valid"\s*:\s*false'
    r'|"authenticated"\s*:\s*false'
    r'|"success"\s*:\s*false'
    r"|login\s*gagal"
    r"|invalid\s+(?:credential|username|password|login|user)"
    r"|incorrect\s+(?:password|username|credential)"
    r"|authentication\s+(?:failed|error)"
    r"|bad\s+credentials"
    r"|\bhttp/\d(?:\.\d)?\s+40[13]\b",
    re.IGNORECASE)
# Objective proof the login SUCCEEDED (reached a post-auth area / authenticated).
_AUTH_SUCCESS_RE = re.compile(
    r"location:\s*\S*/(?:dashboard|home|admin|overview|portal|welcome|profile|account/home)\b"
    r'|"valid"\s*:\s*true'
    r'|"authenticated"\s*:\s*true'
    r'|"is[_-]?authenticated"\s*:\s*true'
    r'|"success"\s*:\s*true'
    r"|(?:sign[\s-]?out|log[\s-]?out)\b"
    r"|welcome[, ]+\w",
    re.IGNORECASE)


def _looks_auth_finding(finding: Dict[str, Any]) -> bool:
    cat = str(finding.get("category") or "").strip().lower()
    if cat in _AUTH_CATEGORIES:
        return True
    return bool(_AUTH_TITLE_RE.search(str(finding.get("title") or "")))


def _auth_login_failed(finding: Dict[str, Any]) -> bool:
    """True when the evidence shows the login attempt did NOT authenticate (a 3xx
    back to the login page / valid:false / 401-403 / failed-login message) and no
    success proof is present."""
    blob = _finding_text_blob(finding)
    return bool(_AUTH_FAIL_RE.search(blob)) and not bool(_AUTH_SUCCESS_RE.search(blob))


def _auth_success_proven(finding: Dict[str, Any]) -> bool:
    """True when the evidence objectively proves the session authenticated — a
    protected/post-auth area was reached (redirect or content), valid:true, or an
    authenticated-only marker (logout link / welcome)."""
    return bool(_AUTH_SUCCESS_RE.search(_finding_text_blob(finding)))


# A server response whose BODY proves the data access FAILED: an application-level
# failure/denied status or an empty data payload. Used to reject the classic
# "cross-origin/JSONP exfiltration" false positive where the mechanism fired but the
# response is an auth failure ({"status":"failure","message":"Authorization failed",
# "data":null}) — no authenticated data actually crossed.
_ACCESS_FAILURE_RE = re.compile(
    r'"status"\s*:\s*"(?:failure|error|denied|unauthorized|forbidden)"'
    r'|authoriz\w*\s+fail|authentic\w*\s+fail|access\s+denied|permission\s+denied'
    r'|\bnot\s+authoriz|\bunauthorized\b|\bforbidden\b|login\s+required|please\s+log\s*in'
    r'|invalid[_ ]?(?:token|credential|session|api[_ ]?key)'
    r'|"data"\s*:\s*null',
    re.I,
)
# A finding that CLAIMS cross-origin / JSONP data exfiltration or authenticated-data access.
_DATA_EXFIL_RE = re.compile(
    r'exfil|cross[- ]origin\s+data|data\s+(?:exfiltrat|theft|leak|received|dumped)'
    r'|credential\s+theft|session\s+theft|jsonp|read\s+(?:authenticated|protected)\s+data',
    re.I,
)


def _claims_data_exfil(finding: Dict[str, Any]) -> bool:
    """True when the finding CLAIMS cross-origin / JSONP data exfiltration or
    authenticated-data access (title / category / extracted-data narrative)."""
    ev = finding.get("evidence") or {}
    hay = " ".join(str(finding.get(k) or "")
                    for k in ("title", "category", "mitre_attack_name"))
    hay += " " + str(ev.get("extracted_data") or "")
    return bool(_DATA_EXFIL_RE.search(hay))


def _response_shows_access_failure(finding: Dict[str, Any]) -> bool:
    """True when the server RESPONSE body proves the data access FAILED (an access/auth
    failure or an empty data payload). The response is ground truth over a narrative claim."""
    ev = finding.get("evidence") or {}
    return bool(_ACCESS_FAILURE_RE.search(str(ev.get("raw_response") or "")))


def _prior_critical_for(campaign: Dict[str, Any],
                        finding: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Return the prior CRITICAL finding with the same root-cause signature."""
    prior = campaign.get("prior_intel") or {}
    if not isinstance(prior, dict):
        return None
    try:
        cur_keys = set(_finding_dedup_keys(finding))
    except Exception:
        return None
    if not cur_keys:
        return None
    for pf in prior.get("known_findings") or []:
        if not isinstance(pf, dict):
            continue
        if str(pf.get("severity") or "").strip().lower() != "critical":
            continue
        try:
            if cur_keys & set(_finding_dedup_keys(pf)):
                return pf
        except Exception:
            continue
    return None


def _qualify_finding(
    campaign: Dict[str, Any],
    finding: Dict[str, Any],
) -> "tuple[Dict[str, Any], List[str]]":
    """
    Enforce the Exploitation-Verification Gate on a single finding.

    Returns the (possibly adjusted) finding and a list of human-readable
    warnings describing every downgrade / reclassification applied. The
    original claim and all warnings are preserved on ``finding["qualification"]``
    so the report and dashboard can show what was claimed vs. what was proven.
    """
    warnings: List[str] = []
    mode = _normalize_engagement_mode(campaign.get("engagement_mode"))

    claimed = _normalize_finding_status(finding.get("status"))

    # Ablation arm (BATITONG_ABLATE contains "verifier"): the executor's raw claim
    # is recorded verbatim -- no downgrade, no severity clamp. The qualification
    # block still records claimed==final so the counterfactual/metrics read zero
    # corrections for this arm (this IS the pre-gate baseline).
    from api.ablation import ablated as _ablated
    if _ablated("verifier"):
        finding["status"] = claimed
        finding["qualification"] = {
            "claimed_status": claimed,
            "final_status": claimed,
            "engagement_mode": mode,
            "gate_warnings": [],
            "verified_at": _now_iso(),
            "ablated": "verifier",
        }
        return finding, []

    status = claimed
    category = str(finding.get("category") or "").strip().lower()
    ev = finding.get("evidence") or {}
    raw_resp = str(ev.get("raw_response") or "")

    # 0) CVSS INTEGRITY. When a finding supplies a complete CVSS 3.1 vector, the
    #    numeric score is DERIVED from it deterministically — an agent cannot
    #    record 9.1 while its own vector computes to 5.3.
    _vec_score = _cvss_base_from_vector(finding.get("cvss_vector"))
    if _vec_score is not None:
        try:
            _claimed_score = float(finding.get("cvss_score") or 0)
        except (TypeError, ValueError):
            _claimed_score = 0.0
        if abs(_claimed_score - _vec_score) >= 0.1:
            warnings.append(
                f"CVSS score {_claimed_score:.1f} recomputed to {_vec_score:.1f} "
                "from the supplied vector (vector is authoritative)."
            )
        finding["cvss_score"] = _vec_score

    # 1) CRASH ≠ EXPLOITATION. A 5xx / connection-drop with no objective artifact
    #    is a denial-of-service / error signal, never an "exploited" objective.
    crash_only = (
        (category in _CRASH_CATEGORIES or _response_is_crash(raw_resp))
        and not _has_objective_artifact(finding)
    )
    if crash_only and _STATUS_RANK[status] >= _STATUS_RANK["exploited"]:
        status = "confirmed"
        if category not in _CRASH_CATEGORIES:
            finding["category"] = "error_based_confirmation"
        warnings.append(
            "crash/5xx with no objective artifact reclassified as an error/DoS "
            "signal (category=error_based_confirmation) and downgraded from "
            f"'{claimed}' to 'confirmed' — a crash is not proof of the attacker objective."
        )

    # 2) EVIDENCE GATE. confirmed+ needs a reproducible request+response (or
    #    command+proof-log). Without it the finding is only a suspected lead.
    if _STATUS_RANK[status] >= _STATUS_RANK["confirmed"] and not _has_request_response(finding):
        warnings.append(
            f"downgraded '{status}' -> 'suspected': no raw_request+raw_response "
            "(or command+log) captured. Confirmed status requires reproducible evidence."
        )
        status = "suspected"

    # 3) OBJECTIVE GATE. exploited+ needs an objective artifact (extracted data,
    #    screenshot, or execution/proof log) — not just a request/response pair.
    if _STATUS_RANK[status] >= _STATUS_RANK["exploited"] and not _has_objective_artifact(finding):
        warnings.append(
            f"downgraded '{status}' -> 'confirmed': no objective artifact "
            "(extracted data / screenshot / execution log). 'exploited' requires "
            "proof the attacker objective was achieved."
        )
        status = "confirmed"

    # 3b) REACHABILITY GATE. Impact cannot be demonstrated against a target that
    #     was unreachable THIS run. If the finding's own evidence shows the target
    #     offline / unresolvable (DNS/timeout/refused), it can be at most a
    #     'suspected' observation — unless it IS the availability finding itself.
    if (_evidence_shows_unreachable(finding)
            and category not in _AVAILABILITY_CATEGORIES
            and _STATUS_RANK[status] >= _STATUS_RANK["confirmed"]):
        warnings.append(
            f"downgraded '{status}' -> 'suspected': the evidence shows the target was "
            "UNREACHABLE this run (DNS/timeout/offline) — impact cannot be demonstrated "
            "against a dead target. Re-test against a live target to confirm."
        )
        status = "suspected"

    # 3c) PRIOR-RUN RE-IMPORT. A finding carried from cross-run memory ("prior
    #     finding" / "previous assessment") may claim 'exploited' ONLY if it was
    #     RE-EXPLOITED this run (a fresh 2xx success in raw_response). Otherwise it
    #     is recorded as 'confirmed' (re-test pending) — prior evidence is not proof
    #     of exploitation in THIS engagement.
    if (_looks_prior_import(finding)
            and _STATUS_RANK[status] >= _STATUS_RANK["exploited"]
            and not _has_fresh_success(finding)):
        warnings.append(
            f"downgraded '{status}' -> 'confirmed': carried from a PRIOR run and not "
            "re-exploited this engagement (no fresh in-run 2xx success). Re-run the "
            "exploit against the live target to record 'exploited'."
        )
        status = "confirmed"

    # 3d) AUTH PROOF GATE. An authentication finding (bypass / valid-or-default
    #     account / obtained session) only earns confirmed+ when the login ACTUALLY
    #     authenticated. The classic false positive is a 3xx redirect BACK to the
    #     login page (or valid:false / 401) mis-read as a successful login.
    if _looks_auth_finding(finding) and _STATUS_RANK[status] >= _STATUS_RANK["confirmed"]:
        if _auth_login_failed(finding):
            warnings.append(
                f"downgraded '{status}' -> 'suspected': the login attempt DID NOT "
                "authenticate — the evidence shows a FAILED login (a 3xx back to the "
                "same login page / valid:false / 401-403 / failed-login message), not "
                "an authentication success. A redirect to the /login path is a REJECTED "
                "login, not a bypass; re-test and reach a protected page to confirm."
            )
            status = "suspected"
        elif (_STATUS_RANK[status] >= _STATUS_RANK["exploited"]
                and not _auth_success_proven(finding)
                and not _has_objective_artifact(finding)):
            warnings.append(
                f"downgraded '{status}' -> 'confirmed': no POST-AUTHENTICATION proof "
                "(a protected page reached WITH the session, valid:true, or "
                "authenticated-only content). 'exploited' for an auth finding requires "
                "demonstrating access AFTER login — not just the login response."
            )
            status = "confirmed"

    # 3e) DATA-ACCESS PROOF GATE. A finding claiming cross-origin / JSONP data
    #     exfiltration (or authenticated-data access) is confirmed+ ONLY when the
    #     response actually RETURNED protected data. The classic false positive is a
    #     200 JSONP/CORS response whose BODY is an ACCESS FAILURE
    #     ({"status":"failure","message":"Authorization failed","data":null}): the
    #     SOP/CORS mechanism fired but NO authenticated data crossed. The response
    #     body is ground truth and overrides a narrative "exfiltration achieved".
    if (_claims_data_exfil(finding)
            and _STATUS_RANK[status] >= _STATUS_RANK["confirmed"]
            and _response_shows_access_failure(finding)):
        warnings.append(
            f"downgraded '{status}' -> 'suspected': the response BODY shows an ACCESS "
            "FAILURE (authorization failed / status:failure / data:null) — the cross-origin "
            "or JSONP mechanism fired but NO authenticated data was returned, so the claimed "
            "data exfiltration was NOT demonstrated. A cross-origin request that receives an "
            "auth-failure (no cross-site credentials accepted) is expected behaviour, not a "
            "data/credential-theft impact."
        )
        status = "suspected"

    # 4) ENGAGEMENT-MODE CEILING. No finding may exceed what the mode authorizes.
    ceiling = _MODE_CEILING.get(mode, "exploited")
    if _STATUS_RANK[status] > _STATUS_RANK[ceiling]:
        warnings.append(
            f"capped '{status}' -> '{ceiling}': engagement mode '{mode}' authorizes "
            f"up to '{ceiling}'. Raise the mode (pentest -> bugbounty -> redteam, with "
            "written authorization) to record deeper post-exploitation findings."
        )
        status = ceiling

    # 5) suspected leads must not carry a high severity — a lead is not an impact.
    if status == "suspected":
        sev = str(finding.get("severity", "")).strip().lower()
        if sev in {"critical", "high", "medium"}:
            warnings.append(
                f"severity '{sev}' lowered to 'low': a suspected lead has no "
                "demonstrated impact (CVSS <= 3.9)."
            )
            finding["severity"] = "low"
            try:
                if float(finding.get("cvss_score") or 0) > 3.9:
                    finding["cvss_score"] = 3.9
            except (TypeError, ValueError):
                finding["cvss_score"] = 3.9

    # 6) PROOF-GATED CRITICAL. A CRITICAL rating asserts trivially-exploitable
    #    full compromise and MUST be backed by an objective exploitation
    #    artifact. A CRITICAL that never reached 'exploited' is a demonstrated
    #    POTENTIAL, not a proven compromise — cap it to HIGH and preserve the
    #    original claim on the finding for the report.
    if (str(finding.get("severity", "")).strip().lower() == "critical"
            and _STATUS_RANK[status] < _STATUS_RANK["exploited"]):
        warnings.append(
            f"severity 'critical' lowered to 'high': a CRITICAL rating requires an "
            f"objective exploitation artifact; this finding is only '{status}' "
            "(the weakness is evidenced, full compromise is not demonstrated) — "
            "reported as demonstrated potential."
        )
        finding["potential_severity"] = "critical"
        finding["severity"] = "high"
        _st = re.sub(r"^\s*critical\s+", "", str(finding.get("title", "")),
                     flags=re.IGNORECASE).strip()
        if _st:
            finding["title"] = _st
        try:
            if float(finding.get("cvss_score") or 0) > 8.9:
                finding["cvss_score"] = 8.9
        except (TypeError, ValueError):
            finding["cvss_score"] = 8.9

    # 7) KNOWN-BENIGN HYGIENE FLOOR. A narrow set of default-framework behaviors
    #    (wp-cron reachable, REST namespace/index listing, version banners) are
    #    public-by-design: hardening hygiene, not a demonstrated impact. Cap them
    #    to LOW so the findings list headlines real risk.
    if _looks_benign(finding) and _STATUS_RANK[status] <= _STATUS_RANK["confirmed"]:
        _sev_b = str(finding.get("severity", "")).strip().lower()
        if _sev_b in {"critical", "high", "medium"}:
            warnings.append(
                f"severity '{_sev_b}' lowered to 'low': matches a public-by-design / "
                "default-framework behavior (hardening hygiene, not demonstrated impact)."
            )
            finding["severity"] = "low"
            finding["hygiene"] = True
            try:
                if float(finding.get("cvss_score") or 0) > 3.9:
                    finding["cvss_score"] = 3.9
            except (TypeError, ValueError):
                finding["cvss_score"] = 3.9

    # 8) CROSS-RUN SEVERITY FLOOR. The same root cause was a CRITICAL in an
    #    earlier run with a validated exploit, and it was re-exploited this run.
    #    An executor must not silently re-score it lower (2026-12-08: the
    #    CVE-2025-29927 data disclosure came back as HIGH/7.5 even though it
    #    returned live merchant POS data). A deliberate downgrade requires an
    #    explicit `severity_override_reason` on the finding.
    if _STATUS_RANK[status] >= _STATUS_RANK["exploited"]:
        sev_now = str(finding.get("severity") or "").strip().lower()
        if _SEV_ORDER.get(sev_now, 9) > _SEV_ORDER["critical"]:
            prior_crit = _prior_critical_for(campaign, finding)
            if prior_crit:
                override = str(finding.get("severity_override_reason") or "").strip()
                if override:
                    finding["severity_floor_waived"] = override
                    warnings.append(
                        f"prior CRITICAL severity downgrade explicitly overridden: {override}"
                    )
                else:
                    finding["severity"] = "critical"
                    finding["severity_floor_applied"] = "prior_cross_run_critical"
                    finding["prior_severity"] = "critical"
                    finding["prior_critical_title"] = prior_crit.get("title", "")
                    warnings.append(
                        f"severity '{sev_now}' raised to 'critical': the same root cause "
                        "was a prior CRITICAL with a validated exploit and it was "
                        "re-exploited this run. A critical impact may only be downgraded "
                        "with an explicit severity_override_reason."
                    )

    finding["status"] = status
    finding["qualification"] = {
        "claimed_status": claimed,
        "final_status": status,
        "engagement_mode": mode,
        "gate_warnings": warnings,
        "verified_at": _now_iso(),
    }
    return finding, warnings


# -----------------------------------------------------------------------
# Evaluator-Optimizer loop (E7) — turn a gate downgrade into a bounded,
# actionable re-attempt directive. The Exploitation-Verification Gate above is
# the EVALUATOR; the executing agent is the OPTIMIZER. When the gate lowers a
# claim because a CLOSEABLE evidence gap is missing (no request/response, no
# objective artifact, a failed-auth login, an unreachable target, or a stale
# prior-run import), we hand the agent ONE precise instruction on what to
# capture plus how many attempts remain. A strict per-finding budget bounds the
# loop so it can never spin forever (Anthropic, "Building Effective Agents").
# Hard caps (engagement-mode ceiling, benign hygiene floor, CVSS-integrity
# recompute) are NOT closeable by "trying harder" and never trigger a retry.
# The directive is ADVISORY: it never mutates status/severity — only a small
# per-finding counter is persisted so the budget survives re-pushes.
# -----------------------------------------------------------------------
_REATTEMPT_BUDGET = 2


def _reattempt_directive(
    finding: Dict[str, Any],
    warnings: List[str],
    prior_count: int,
    budget: int = _REATTEMPT_BUDGET,
) -> Optional[Dict[str, Any]]:
    """Return a structured optimizer directive when a CLOSEABLE evidence gap
    downgraded the claim, else ``None``. Pure function; never raises."""
    try:
        q = finding.get("qualification") or {}
        claimed = _normalize_finding_status(q.get("claimed_status") or finding.get("status"))
        final = _normalize_finding_status(q.get("final_status") or finding.get("status"))
        claimed_rank = _STATUS_RANK.get(claimed, 0)
        status_downgraded = claimed_rank > _STATUS_RANK.get(final, 0)
        # A CRITICAL severity capped to HIGH (rule 6) leaves status unchanged but is
        # still a closeable gap: capture the objective artifact to justify CRITICAL.
        critical_capped = (bool(finding.get("potential_severity"))
                           and not _has_objective_artifact(finding))
        if not warnings or not (status_downgraded or critical_capped):
            return None

        # Identify the SINGLE closeable gap, in the gate's own priority order.
        gap = directive = None
        if (status_downgraded and claimed_rank >= _STATUS_RANK["confirmed"]
                and not _has_request_response(finding)):
            gap = "request_response"
            directive = ("Re-run the exploit and capture BOTH the raw HTTP request AND the raw "
                         "response (or the command + its output log), then re-push — a 'confirmed' "
                         "claim needs reproducible request/response evidence.")
        elif _looks_auth_finding(finding) and _auth_login_failed(finding):
            gap = "auth_login"
            directive = ("The login did NOT authenticate (3xx back to the login page / valid:false "
                         "/ 401-403). Fix the credential or technique, reach a protected page WITH "
                         "the session, then re-push with that post-auth proof.")
        elif ((critical_capped or (status_downgraded and claimed_rank >= _STATUS_RANK["exploited"]))
                and not _has_objective_artifact(finding)):
            gap = "objective_artifact"
            directive = ("Drive the exploit to an OBJECTIVE artifact — extracted/redacted data, a "
                         "screenshot of impact, or an execution/proof log showing the attacker "
                         "objective was met — then re-push as 'exploited'.")
        elif _evidence_shows_unreachable(finding):
            gap = "reachability"
            directive = ("The target was UNREACHABLE this run (DNS/timeout/offline). Re-test against "
                         "a live target and re-push once it responds.")
        elif _looks_prior_import(finding) and not _has_fresh_success(finding):
            gap = "reexploit"
            directive = ("This was carried from a PRIOR run. Re-run the exploit against the live "
                         "target THIS engagement to capture a fresh 2xx success, then re-push.")
        if not gap:
            # The downgrade was a hard cap (mode ceiling / benign / cvss) — not closeable.
            return None

        remaining = max(0, budget - prior_count)
        if remaining <= 0:
            return {
                "should_retry": False,
                "gap": gap,
                "reason": "budget_exhausted",
                "attempts_used": prior_count,
                "budget": budget,
                "directive": (f"Re-attempt budget exhausted ({prior_count}/{budget}). Record this "
                              f"finding at its verified status '{final}' and move on."),
            }
        return {
            "should_retry": True,
            "gap": gap,
            "attempts_used": prior_count,
            "attempts_remaining": remaining,
            "budget": budget,
            "directive": directive,
        }
    except Exception:
        return None


# -----------------------------------------------------------------------
# 1. Init campaign — creates project/target/campaign skeleton
# -----------------------------------------------------------------------

def init_live_campaign(
    session_id: str,
    target_host: str,
    target_ip: str,
    project_name: str = "Batitong Assessment",
    project_id: Optional[str] = None,
    target_id: Optional[str] = None,
    methodology: str = "ISO 27001 / NIST SP 800-115 / MITRE ATT&CK",
    ports: Optional[List[Dict[str, Any]]] = None,
    technologies: Optional[List[Dict[str, Any]]] = None,
    os_info: str = "",
    engagement_mode: str = "pentest",
) -> Dict[str, str]:
    """
    Initialize a live campaign. Creates project + target + campaign skeleton.
    Rule: 1 project = 1 target.
    """
    now = _now_iso()
    today = _today_compact()

    ports = ports or []
    technologies = technologies or []
    engagement_mode = _normalize_engagement_mode(engagement_mode)
    # Expand the standards baseline beyond the legacy default so the deliverable
    # reflects the full professional framework set per mode (OWASP WSTG v4.2,
    # MASTG v2, PTES, TIBER-EU, ...). A custom methodology is kept verbatim.
    methodology = _resolve_methodology(methodology, engagement_mode)

    resolved_target = None

    if target_id:
        resolved_target = load_target(target_id)

    if not resolved_target:
        resolved_target = find_target_by_host_or_ip(target_host, target_ip)

    if resolved_target:
        target_id = resolved_target["id"]
    else:
        target_id = target_id or f"tgt_{uuid.uuid4().hex[:6]}"

    resolved_project = None

    if project_id:
        resolved_project = load_project(project_id)

    if not resolved_project:
        resolved_project = find_project_by_target_id(target_id)

    if not resolved_project and resolved_target and resolved_target.get("project_id"):
        resolved_project = load_project(resolved_target["project_id"])

    if resolved_project:
        project_id = resolved_project["id"]
    else:
        project_id = project_id or f"proj_{uuid.uuid4().hex[:6]}"

    existing_project = load_project(project_id)
    if existing_project and existing_project.get("target_id") not in (None, target_id):
        linked_project = find_project_by_target_id(target_id)
        if linked_project:
            project_id = linked_project["id"]
        else:
            project_id = f"proj_{uuid.uuid4().hex[:6]}"

    # A project is per TARGET, not per engagement mode. Never let the default
    # placeholder leak into the dashboard: derive a neutral target-based name.
    # Existing custom names (including operator-chosen ones) are never renamed.
    resolved_project_name = str(project_name or "").strip()
    if (not resolved_project_name
            or resolved_project_name == "Batitong Assessment"):
        resolved_project_name = f"{target_host or target_ip or target_id} Assessment"

    existing_project = load_project(project_id)
    if existing_project:
        # NEVER overwrite an existing CUSTOM project name — sub-agents must not
        # rename the project created by the orchestrator. Only a placeholder is
        # replaced with the neutral target-derived name.
        if str(existing_project.get("name") or "").strip() in ("", "Batitong Assessment"):
            existing_project["name"] = resolved_project_name
        existing_project["target_id"] = target_id
        existing_project.setdefault("description", f"Assessment on {target_host}")
        existing_project.setdefault("tags", [])
        save_project(existing_project)
    else:
        save_project({
            "id": project_id,
            "name": resolved_project_name,
            "description": f"Assessment on {target_host}",
            "created_at": now,
            "target_id": target_id,
            "tags": [],
        })

    existing_target = load_target(target_id)
    if existing_target:
        existing_target["project_id"] = project_id
        existing_target["host"] = target_host
        existing_target["ip"] = target_ip
        existing_target["ports"] = ports
        existing_target["technologies"] = technologies
        existing_target["os"] = os_info
        existing_target["status"] = existing_target.get("status", "scanned")
        existing_target["risk_level"] = existing_target.get("risk_level", "none")
        existing_target["last_seen"] = now
        existing_target.setdefault("first_seen", now)
        save_target(existing_target)
    else:
        save_target({
            "id": target_id,
            "project_id": project_id,
            "host": target_host,
            "ip": target_ip,
            "ports": ports,
            "technologies": technologies,
            "os": os_info,
            "status": "scanned",
            "risk_level": "none",
            "first_seen": now,
            "last_seen": now,
        })

    # Check if this session is a sub-agent
    is_subagent = _is_subagent_session(session_id)

    # If sub-agent: reuse the parent campaign instead of creating a new one
    parent_campaign_id = None
    if is_subagent:
        parent_campaign_id = _find_parent_campaign_id(session_id)

    if parent_campaign_id:
        # Sub-agent: push nodes into the PARENT campaign, don't create a new campaign
        stack_nodes = _build_stack_nodes(
            campaign_id=parent_campaign_id,
            project_id=project_id,
            target_id=target_id,
            target_host=target_host,
            target_ip=target_ip,
            os_info=os_info,
            ports=ports,
            technologies=technologies,
        )
        infra_path = INFRASTRUCTURE_DIR / f"{parent_campaign_id}.json"
        existing_nodes = _read_json(infra_path)
        if not isinstance(existing_nodes, list):
            existing_nodes = []
        existing_ids = {n["id"] for n in existing_nodes if n.get("id")}
        for n in stack_nodes:
            if n.get("id") and n["id"] not in existing_ids:
                existing_nodes.append(n)
        _write_json(infra_path, existing_nodes)

        return {
            "project_id": project_id,
            "target_id": target_id,
            "campaign_id": parent_campaign_id,
            "status": "subagent_merged_into_parent",
        }

    campaign_id = f"camp_{today}_{session_id}"

    # Cross-run memory: seed this campaign with what earlier assessments of the
    # SAME target already proved (planes, tech versions, prior findings) so a
    # narrow run doesn't re-guess versions or 'forget' a plane (Keycloak/Drupal).
    # Ablation: with E6 (selfimprove) disabled, run COLD -- no cross-run memory, so a
    # 'no-scaffold' arm cannot inherit a prior arm's discoveries (experiment hygiene).
    try:
        from api.ablation import ablated as _ablated
        prior_intel = ({} if _ablated("selfimprove")
                       else _aggregate_target_intel(target_id, exclude_campaign_id=campaign_id))
    except Exception:
        prior_intel = {}

    campaign = {
        "id": campaign_id,
        "project_id": project_id,
        "target_id": target_id,
        "session_id": session_id,
        "is_subagent": is_subagent,
        "date": now,
        "duration_seconds": 0,
        "status": "running",
        "methodology": methodology,
        "engagement_mode": engagement_mode,
        "roe": _roe_for_mode(engagement_mode),
        "agents_dispatched": [],
        "cascade_depth": 0,
        "overall_risk": "none",
        "stats": {
            "total_findings": 0,
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
            "info": 0,
            "suspected": 0,
            "confirmed": 0,
            "exploited": 0,
            "post_exploited": 0,
            "cleaned_up": 0,
            "unconfirmed": 0,
        },
        "report_path": "",
        "executive_summary": "",
        "prior_intel": prior_intel,
    }
    # Experiment bookkeeping: stamp the ablation arm + replicate seed so
    # Research/metrics.py can group runs by arm (absent in production runs).
    from api.ablation import arm as _exp_arm, seed as _exp_seed, active_ablations as _exp_abl
    _arm_label = _exp_arm()
    if _arm_label:
        campaign["experiment_arm"] = _arm_label
        campaign["experiment_seed"] = _exp_seed()
        campaign["ablations"] = _exp_abl()
    save_campaign(campaign)

    # Only init empty vulns if file doesn't exist yet
    vuln_path = VULNERABILITIES_DIR / f"{campaign_id}.json"
    if not vuln_path.exists():
        _write_json(vuln_path, [])

    stack_nodes = _build_stack_nodes(
        campaign_id=campaign_id,
        project_id=project_id,
        target_id=target_id,
        target_host=target_host,
        target_ip=target_ip,
        os_info=os_info,
        ports=ports,
        technologies=technologies,
    )
    # Merge with existing infra nodes instead of overwriting
    infra_path = INFRASTRUCTURE_DIR / f"{campaign_id}.json"
    existing_nodes = _read_json(infra_path)
    if not isinstance(existing_nodes, list):
        existing_nodes = []
    existing_ids = {n["id"] for n in existing_nodes if n.get("id")}
    for n in stack_nodes:
        if n.get("id") and n["id"] not in existing_ids:
            existing_nodes.append(n)
    _write_json(infra_path, existing_nodes)

    return {
        "project_id": project_id,
        "target_id": target_id,
        "campaign_id": campaign_id,
        "status": "campaign_initialized",
        "prior_intel": prior_intel,
    }


# -----------------------------------------------------------------------
# 2. Push a single finding (vulnerability) — incremental
# -----------------------------------------------------------------------

def _finding_norm_title(finding: Dict[str, Any]) -> str:
    """Normalized title for dedup: lowercase, drop a trailing parenthetical and a
    leading severity adjective, collapse whitespace. Keeps the DISTINGUISHING
    body of the title so genuinely different issues stay distinct."""
    title = str(finding.get("title", "")).strip().lower()
    title = re.sub(r"\s*\([^()]*\)\s*$", "", title)                       # trailing (...)
    title = re.sub(r"^(critical|high|medium|low|informational|info)\s+", "", title)
    title = re.sub(r"\s+", " ", title).strip()
    return title


def _finding_endpoint_path(finding: Dict[str, Any]) -> "tuple[str, str]":
    """Return (endpoint, host-less path) with scheme/host/query/fragment stripped."""
    endpoint = str(
        finding.get("endpoint")
        or finding.get("url")
        or finding.get("location")
        or ""
    ).strip().lower()
    # Agents sometimes append "(and /api/...)" or a comma-separated list to the
    # endpoint. Normalize to the first concrete URL/path so the same root cause
    # is not split into several endpoints (and a weaker duplicate cannot bypass
    # dedupe/memory matching).
    endpoint = re.split(r"[\s,;]+", endpoint, maxsplit=1)[0]
    ep = re.sub(r"^https?://", "", endpoint)           # drop scheme
    ep = ep.split("?", 1)[0].split("#", 1)[0]          # drop query/fragment
    path = ep[ep.index("/"):].strip("/") if "/" in ep else ""  # host-less path
    return endpoint, path


_FINDING_CATEGORY_ALIASES = {
    "cors": "cors_misconfiguration",
    "cors_misconfig": "cors_misconfiguration",
    "cors_misconfiguration": "cors_misconfiguration",
    "auth-bypass": "auth_bypass",
    "broken-access-control": "broken_access_control",
    "sql-injection": "sql_injection",
    "info_disclosure": "information_disclosure",
    "information-disclosure": "information_disclosure",
    "rate_limit": "missing_rate_limiting",
    "missing_rate_limit": "missing_rate_limiting",
    "missing_rate_limiting": "missing_rate_limiting",
}


def _canonical_category(value: Any) -> str:
    """Normalize finding categories used by dedupe/coverage.

    Agents legitimately use aliases (`cors` vs `cors_misconfiguration`); treating
    them as different root causes produced duplicate CORS findings and hid a
    depth gap from the coverage oracle (2026-12-07 merchant campaign).
    """
    cat = str(value or "").strip().lower()
    return _FINDING_CATEGORY_ALIASES.get(cat, cat)


def _finding_dedup_keys(finding: Dict[str, Any]) -> List[str]:
    """All candidate signatures for the SAME root cause. Two findings are the
    same when ANY key matches:
      (1) category + endpoint PATH — reworded title, same endpoint (e.g.
          "Unpublished Content Enumeration ..." and "... 3884+ IDs ...").
      (2) specific normalized full title + category — the SAME issue reported at
          different endpoint granularity (e.g. a site-wide CORS policy reported
          once against the host and once against a deep /wp-json/... URL).
    New-wins upsert on ANY match preserves the verifier's in-place downgrade
    (it re-pushes with the SAME title+endpoint)."""
    endpoint, path = _finding_endpoint_path(finding)
    category = _canonical_category(finding.get("category"))
    keys: List[str] = []
    if category and path:
        keys.append(f"cat:{category}|path:{path}")
    nt = _finding_norm_title(finding)
    epkey = _norm_endpoint_key(endpoint) or path
    if len(nt) >= 12:
        keys.append(f"title:{nt}|cat:{category}")
        # Same root cause reported under two category aliases on the same endpoint
        # (e.g. auth_bypass vs access_control_bypass for the same CVE). Use the
        # host-aware endpoint so an identical title/path on another host does not
        # collapse two real findings into one.
        if epkey:
            keys.append(f"title:{nt}|ep:{epkey}")
    # A CVE id + endpoint is the most stable root-cause identity across title
    # rewordings and category aliases (e.g. "authorization bypass" vs
    # "authentication bypass" for the same CVE-2025-29927 finding).
    cve_m = re.search(
        r"CVE-\d{4}-\d{4,}",
        f"{finding.get('title') or ''} {finding.get('cve') or ''}",
        re.IGNORECASE,
    )
    if cve_m and epkey:
        keys.append(f"cve:{cve_m.group(0).lower()}|ep:{epkey}")
    if not keys:
        t2 = re.sub(r"\s+[—-]\s+.*$", "", nt)          # reword-tolerant fallback
        keys.append(f"{t2}|{path or endpoint}")
    return keys


def _finding_dedup_key(finding: Dict[str, Any]) -> str:
    """Primary signature — used where a single stable key is needed (e.g.
    cross-run intel aggregation). Prefer `cve:<id>|ep:<endpoint>` when present
    so the same CVE reported under different categories is one memory record."""
    keys = _finding_dedup_keys(finding)
    for key in keys:
        if key.startswith("cve:"):
            return key
    return keys[0]


_REDACTION_PLACEHOLDER_RE = re.compile(r"<redacted>|\[redacted\]", re.IGNORECASE)
_SECRET_PLACEHOLDER_RE = re.compile(
    r"(?i)(?:client[_-]?secret|secret|password|passwd|api[_-]?key|access[_-]?token|"
    r"refresh[_-]?token|auth[_-]?token|authorization|bearer|cookie|dsn|credential)"
    r"[^\n\r]{0,80}?\*{3,}"
)


def _evidence_placeholder_fields(finding: Dict[str, Any]) -> List[str]:
    """Fields where the AGENT substituted <redacted>/*** for raw evidence.

    The provider already gets a `__BTNG_SEC_*__` token automatically; storing an
    agent-written placeholder destroys the operator's raw-evidence detail. This
    is deliberately scoped to evidence fields, not descriptions/titles, and `***`
    is only flagged next to a secret-like key to avoid wildcard false positives.
    """
    ev = finding.get("evidence") if isinstance(finding.get("evidence"), dict) else {}
    fields: List[str] = []
    candidates: List[tuple] = []
    for key in ("raw_request", "raw_response", "extracted_data", "commands",
                "payloads", "logs", "explanation", "screenshots"):
        if key in ev:
            candidates.append((f"evidence.{key}", ev.get(key)))
    for key in ("raw_request", "raw_response", "extracted_data",
                "evidence_commands", "evidence_logs"):
        if key in finding:
            candidates.append((key, finding.get(key)))
    for name, value in candidates:
        if value in (None, "", [], {}):
            continue
        try:
            text = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False)
        except (TypeError, ValueError):
            text = str(value)
        if _REDACTION_PLACEHOLDER_RE.search(text) or _SECRET_PLACEHOLDER_RE.search(text):
            fields.append(name)
    return sorted(set(fields))


def push_finding(
    campaign_id: str,
    finding: Dict[str, Any],
) -> Dict[str, Any]:
    """
    Push a single vulnerability finding to the dashboard.
    Appends to the campaign's vulnerabilities file and updates stats.
    """
    vuln_path = VULNERABILITIES_DIR / f"{campaign_id}.json"
    vulns = _read_json(vuln_path)
    if not isinstance(vulns, list):
        vulns = []

    campaign = load_campaign(campaign_id)
    if not campaign:
        return {"error": f"Campaign {campaign_id} not found"}

    # Terminal-status guard — once a campaign is finalized (completed/failed/partial/
    # aborted) it MUST NOT accept new findings. A deep sub-agent that outlived the
    # orchestrator (the reaper cannot always kill nested workers) would otherwise keep
    # inflating a closed campaign's finding count AFTER finalize — the root cause of the
    # "failed campaign whose findings keep growing" report. An empty/None status is
    # treated as still-running so live campaigns are never blocked.
    _raw_status = str(campaign.get("status") or "").strip().lower()
    if _raw_status and _normalize_campaign_status(_raw_status) in _TERMINAL_CAMPAIGN_STATUSES:
        _term = _normalize_campaign_status(_raw_status)
        return {
            "rejected": True,
            "reason": "campaign_terminal",
            "campaign_id": campaign_id,
            "status": _term,
            "message": (
                f"Campaign {campaign_id} is '{_term}' and no longer accepts findings. "
                "The run has ended — start a new campaign to record additional findings."
            ),
        }

    if not finding.get("id"):
        finding["id"] = f"vuln_{uuid.uuid4().hex[:6]}"

    finding["campaign_id"] = campaign_id
    finding["project_id"] = campaign.get("project_id")
    finding["target_id"] = campaign.get("target_id")
    finding["severity"] = str(finding.get("severity", "info")).strip().lower()
    finding["category"] = _canonical_category(finding.get("category"))

    # Raw-evidence plane guard: reject AGENT-side masking. Provider redaction is
    # automatic and uses opaque __BTNG_SEC_* tokens; dashboard storage must keep
    # the real value. Do not silently store <redacted>/*** as "evidence".
    placeholders = _evidence_placeholder_fields(finding)
    if placeholders:
        return {
            "vuln_id": finding.get("id", ""),
            "campaign_id": campaign_id,
            "status": "rejected",
            "reason": "raw_evidence_placeholder",
            "placeholder_fields": placeholders,
            "message": (
                "Raw evidence contains an agent-side placeholder (<redacted> or "
                "*** near a secret-like key). The dashboard is the raw-evidence "
                "plane; the provider redactor runs automatically and the MCP layer "
                "restores __BTNG_SEC_*__ tokens before storage. Re-capture the live "
                "response and re-push the real value, or preserve the token exactly. "
                "Never substitute <redacted>/*** yourself."
            ),
        }

    # Exploitation-Verification Gate — the server is the authority on STATUS.
    # A crash is not an exploit; confirmed/exploited require real evidence; and
    # no finding may exceed the engagement mode's exploitation ceiling.
    finding, gate_warnings = _qualify_finding(campaign, finding)

    # Guarantee a concrete remediation is PERSISTED on the finding — the client
    # deliverable (frontend ProfessionalReport) reads the stored field directly,
    # so an empty one renders "Not documented by the assessing agent".
    if not str(finding.get("remediation") or "").strip():
        finding["remediation"] = _default_remediation(
            finding.get("category"), finding.get("title", ""))

    # Dedup / upsert — an agent frequently re-pushes the SAME issue with
    # "corrected evidence", a reworded title, or a different endpoint granularity
    # (host vs deep URL). Match on ANY shared root-cause signature and UPDATE the
    # existing entry in place (new-wins, which preserves the verifier's in-place
    # downgrade) instead of appending a duplicate.
    new_keys = set(_finding_dedup_keys(finding))
    dedup_action = "appended"
    prior_reattempts = 0
    for idx, existing in enumerate(vulns):
        if new_keys & set(_finding_dedup_keys(existing)):
            finding["id"] = existing.get("id", finding["id"])
            # A weaker duplicate must not overwrite a stronger stored result.
            # The 2026-12-08 incident: a low/suspected duplicate of the CVE was
            # pushed after the high/confirmed finding and could have masked it.
            # Only a verifier/tester (or an explicit verification_of) may apply a
            # downgrade; everyone else keeps the stronger record.
            old_status = _normalize_finding_status(existing.get("status"))
            new_status = _normalize_finding_status(finding.get("status"))
            old_rank = _STATUS_RANK.get(old_status, 0)
            new_rank = _STATUS_RANK.get(new_status, 0)
            old_sev = _SEV_ORDER.get(str(existing.get("severity") or "").lower(), 9)
            new_sev = _SEV_ORDER.get(str(finding.get("severity") or "").lower(), 9)
            agent = str(finding.get("discovered_by_agent") or "").strip().lower()
            trusted_verifier = (
                agent in {"verifier", "tester"}
                or bool(finding.get("verification_of"))
                or bool(finding.get("verifier"))
            )
            if (new_rank < old_rank or new_sev > old_sev) and not trusted_verifier:
                return {
                    "vuln_id": existing.get("id", finding.get("id", "")),
                    "campaign_id": campaign_id,
                    "total_findings": len(vulns),
                    "status": "finding_pushed",
                    "dedup_action": "kept_stronger",
                    "final_status": old_status,
                    "gate_warnings": [
                        f"A weaker duplicate ({new_status}/{finding.get('severity')}) "
                        f"was not allowed to overwrite the stored {old_status}/"
                        f"{existing.get('severity')} result. Use a verifier/tester "
                        "verdict (or verification_of) to downgrade it explicitly."
                    ],
                    "reattempt": None,
                    "composition": None,
                }
            for ts_field in ("created_at", "first_seen", "discovered_at"):
                if existing.get(ts_field) and not finding.get(ts_field):
                    finding[ts_field] = existing[ts_field]
            # Carry the E7 re-attempt counter across the upsert so the loop budget
            # is enforced over the finding's WHOLE lifetime, not per re-push.
            try:
                prior_reattempts = int((existing.get("reattempt") or {}).get("count") or 0)
            except (TypeError, ValueError):
                prior_reattempts = 0
            finding["updated_at"] = _now_iso()
            vulns[idx] = finding
            dedup_action = "updated"
            break
    if dedup_action == "appended":
        vulns.append(finding)

    # Evaluator-Optimizer loop (E7, gated): when a CLOSEABLE evidence gap lowered
    # the claim, hand the agent one precise re-attempt directive with a bounded
    # budget. Advisory-only — the stored status/severity are untouched; only a
    # small counter is persisted so the budget survives re-pushes.
    reattempt = None
    try:
        from api.ablation import ablated as _ablated
        if not _ablated("evaloptimizer"):
            reattempt = _reattempt_directive(finding, gate_warnings, prior_reattempts)
            if reattempt is not None:
                finding["reattempt"] = {
                    "count": prior_reattempts + 1,
                    "budget": reattempt.get("budget", _REATTEMPT_BUDGET),
                    "gap": reattempt.get("gap"),
                    "updated_at": _now_iso(),
                }
    except Exception:
        reattempt = None

    # Composition Advisor (E8, gated): surface live attack-chain composition
    # opportunities (partial chains to advance, findings to fuse, footholds to
    # pivot from). Advisory-only; the orchestrator/planner decides how to act.
    composition = None
    try:
        from api.ablation import ablated as _ablated_comp
        if not _ablated_comp("composition"):
            _opps = _composition_opportunities(campaign, vulns, get_access(campaign_id))
            composition = _opps or None
    except Exception:
        composition = None

    _write_json(vuln_path, vulns)

    stats = campaign.get("stats", {})
    stats["total_findings"] = len(vulns)

    for sev in ("critical", "high", "medium", "low", "info"):
        stats[sev] = sum(
            1 for v in vulns
            if str(v.get("severity", "info")).strip().lower() == sev
        )

    # Lifecycle status counts (canonical) + legacy 'unconfirmed' alias for the
    # older dashboard shape (unconfirmed == suspected).
    for st in LIFECYCLE:
        stats[st] = sum(
            1 for v in vulns
            if _normalize_finding_status(v.get("status")) == st
        )
    stats["unconfirmed"] = stats.get("suspected", 0)

    campaign["stats"] = stats

    if stats.get("critical", 0) > 0:
        campaign["overall_risk"] = "critical"
    elif stats.get("high", 0) > 0:
        campaign["overall_risk"] = "high"
    elif stats.get("medium", 0) > 0:
        campaign["overall_risk"] = "medium"
    elif stats.get("low", 0) > 0:
        campaign["overall_risk"] = "low"
    else:
        campaign["overall_risk"] = "none"

    # Attribution: findings already carry discovered_by_agent; roll it into the
    # campaign's dispatch ledger so coverage/UI/report can show which specialists
    # actually produced evidence (agents_dispatched used to stay empty).
    agent = str(finding.get("discovered_by_agent") or "").strip()
    if agent:
        dispatched = campaign.get("agents_dispatched")
        if not isinstance(dispatched, list):
            dispatched = []
        if not any(
            isinstance(a, dict)
            and str(a.get("agent") or a.get("name") or a.get("type") or "").strip().lower()
            == agent.lower()
            for a in dispatched
        ):
            dispatched.append({"agent": agent, "level": 1})
        campaign["agents_dispatched"] = dispatched
        campaign["cascade_depth"] = max(int(campaign.get("cascade_depth") or 0), 1)

    save_campaign(campaign)

    target_id = campaign.get("target_id")
    if target_id:
        target = load_target(target_id)
        if target:
            target["risk_level"] = campaign["overall_risk"]
            _compromised = (
                stats.get("exploited", 0)
                + stats.get("post_exploited", 0)
                + stats.get("cleaned_up", 0)
            ) > 0
            target["status"] = "compromised" if _compromised else "vulnerable"
            target["last_seen"] = _now_iso()
            save_target(target)

    return {
        "vuln_id": finding["id"],
        "campaign_id": campaign_id,
        "total_findings": len(vulns),
        "status": "finding_pushed",
        "dedup_action": dedup_action,
        "final_status": finding["status"],
        "gate_warnings": gate_warnings,
        "reattempt": reattempt,
        "composition": composition,
    }


# -----------------------------------------------------------------------
# 3. Push an infrastructure node — incremental
# -----------------------------------------------------------------------

def push_infra_node(
    campaign_id: str,
    node: Dict[str, Any],
) -> Dict[str, Any]:
    """
    Push a single infrastructure node to the dashboard.
    Appends to the campaign's infrastructure file.
    Also links the node to campaign + project + target.
    """
    infra_path = INFRASTRUCTURE_DIR / f"{campaign_id}.json"
    nodes = _read_json(infra_path)
    if not isinstance(nodes, list):
        nodes = []

    campaign = load_campaign(campaign_id)
    if not campaign:
        return {"error": f"Campaign {campaign_id} not found"}

    if not node.get("id"):
        node["id"] = f"node_{uuid.uuid4().hex[:6]}"

    node["campaign_id"] = campaign_id
    node["project_id"] = campaign.get("project_id")
    node["target_id"] = campaign.get("target_id")

    existing_ids = {n["id"] for n in nodes if n.get("id")}
    if node["id"] not in existing_ids:
        nodes.append(node)
        _write_json(infra_path, nodes)

    _sync_target_metadata_from_node(campaign, node)

    return {
        "node_id": node["id"],
        "campaign_id": campaign_id,
        "project_id": node.get("project_id"),
        "target_id": node.get("target_id"),
        "total_nodes": len(nodes),
        "status": "node_pushed",
    }


# -----------------------------------------------------------------------
# Evidence artifacts — per-campaign SERVED store (screenshots + extraction)
# -----------------------------------------------------------------------

# Evidence-artifact allowlist / sanitizer / size-cap live in json_storage as the
# SINGLE SOURCE OF TRUTH shared with the http_server SERVE side (issue-A #1).
def save_artifact(
    campaign_id: str,
    filename: str,
    content_b64: str,
    kind: str = "screenshot",
    finding_id: str = "",
) -> Dict[str, Any]:
    """Persist a binary/text EVIDENCE artifact under the PER-CAMPAIGN store and
    return a served URL. Screenshots and large redacted extraction dumps that
    cannot be inlined in a finding live here so they survive and render in the
    deliverable. SECURITY: the name is sanitized (no traversal), the extension
    is allowlisted (no SVG/HTML/exec), and the decoded payload is size-capped.
    The allowlist / sanitizer / cap are the SAME objects the serve route
    validates against (json_storage.ARTIFACT_EXT_MIME / safe_artifact_token /
    ARTIFACT_MAX_BYTES) so save and serve can never drift."""
    cid = safe_artifact_token(campaign_id, "campaign")
    base = safe_artifact_token(Path(str(filename or "")).name, "artifact")
    ext = base.rsplit(".", 1)[-1].lower() if "." in base else ""
    if ext not in ARTIFACT_EXT_MIME:
        return {"error": f"extension '.{ext}' not allowed",
                "allowed": sorted(ARTIFACT_EXT_MIME)}
    try:
        raw = base64.b64decode(str(content_b64 or ""), validate=True)
    except Exception:
        return {"error": "content_b64 is not valid base64"}
    if not raw:
        return {"error": "empty artifact"}
    if len(raw) > ARTIFACT_MAX_BYTES:
        return {"error": f"artifact exceeds {ARTIFACT_MAX_BYTES} bytes",
                "bytes": len(raw)}

    art_dir = ARTIFACTS_DIR / cid
    art_dir.mkdir(parents=True, exist_ok=True)
    try:
        import os as _os
        _os.chmod(art_dir, 0o700)
    except OSError:
        pass
    dest = art_dir / base
    if dest.exists():
        stem = base[:-(len(ext) + 1)] if ext else base
        base = f"{stem}_{uuid.uuid4().hex[:6]}.{ext}"
        dest = art_dir / base
    dest.write_bytes(raw)
    try:
        import os as _os
        _os.chmod(dest, 0o600)
    except OSError:
        pass

    return {
        "url": f"/api/v1/artifacts/{cid}/{base}",
        "filename": base,
        "campaign_id": cid,
        "kind": kind,
        "finding_id": finding_id,
        "bytes": len(raw),
        "content_type": ARTIFACT_EXT_MIME[ext],
    }


# -----------------------------------------------------------------------
# 4. Report auto-generator (called when agent passes a path/reference)
# -----------------------------------------------------------------------

# ── Category-keyed default remediation ─────────────────────────────
# Guarantees every finding ships an actionable remediation even when the
# discovering agent left it blank (the "Not documented by the assessing agent"
# gap seen in real reports).
_DEFAULT_REMEDIATION: Dict[str, str] = {
    "user_enumeration": (
        "Return identical responses (status code, body, timing) for valid and "
        "invalid identifiers; disable author/user archives and REST author "
        "embedding; rate-limit and monitor enumeration attempts."
    ),
    "information_disclosure": (
        "Restrict the endpoint to authenticated/authorized callers and return "
        "only the fields required for the public use case. Strip internal "
        "identifiers, versions, e-mail addresses and metadata from public "
        "responses."
    ),
    "broken_access_control": (
        "Enforce server-side authorization on every request bound to the "
        "authenticated principal. For CORS, replace origin reflection with a "
        "strict allowlist and NEVER combine a reflected/wildcard origin with "
        "Access-Control-Allow-Credentials: true."
    ),
    "cors_misconfiguration": (
        "Replace Origin reflection with a strict server-side allowlist of "
        "trusted origins. Never return Access-Control-Allow-Credentials: true "
        "with a reflected or 'null' origin. Drop PUT/PATCH/DELETE from the "
        "cross-origin method set on public endpoints."
    ),
    "csp_misconfiguration": (
        "Deploy a strict Content-Security-Policy (default-src 'self'; "
        "object-src 'none'; base-uri 'self') in report-only mode first, then "
        "enforce. Add a reporting endpoint to catch violations."
    ),
    "authentication_misconfiguration": (
        "Disable unused grant types (e.g. ROPC/password); require the "
        "authorization-code flow with PKCE; add rate limiting, account lockout "
        "and anomaly detection on the token/login endpoints."
    ),
    "jwt_algorithm_confusion": (
        "Reject 'none' and reject symmetric algorithms when an asymmetric key "
        "is expected. Pin an explicit allowlist of signing algorithms "
        "(RS256/ES256) and validate 'alg' server-side against the key type."
    ),
    "idor": (
        "Enforce per-object authorization checks bound to the authenticated "
        "principal on every reference; use unguessable identifiers; deny by "
        "default."
    ),
    "misconfiguration": (
        "Disable or restrict the exposed default functionality and apply the "
        "platform vendor's least-privilege hardening guidance."
    ),
    "cookie_security": (
        "Set Secure, HttpOnly (where JavaScript access is not required) and "
        "SameSite=Lax/Strict on all cookies; never set cookies with empty names."
    ),
    "error_based_confirmation": (
        "Return generic error pages, disable stack traces/debug output in "
        "production, and log diagnostic detail server-side only."
    ),
}


def _default_remediation(category: Any, title: str = "") -> str:
    cat = str(category or "").strip().lower()
    if cat in _DEFAULT_REMEDIATION:
        return _DEFAULT_REMEDIATION[cat]
    t = f"{title}".lower()
    for needle, key in (
        ("cors", "cors_misconfiguration"),
        ("content-security", "csp_misconfiguration"),
        ("csp", "csp_misconfiguration"),
        ("jwt", "jwt_algorithm_confusion"),
        ("algorithm", "jwt_algorithm_confusion"),
        ("enumerat", "user_enumeration"),
        ("cookie", "cookie_security"),
        ("idor", "idor"),
        ("disclos", "information_disclosure"),
    ):
        if needle in t:
            return _DEFAULT_REMEDIATION[key]
    return (
        "Restrict access to authorized callers, apply least-privilege "
        "authorization, and follow the platform vendor's security-hardening "
        "guidance for this component."
    )


# ── Deterministic attack-chain inference ─────────────────────────────
# Agents rarely tag findings with an explicit chain id, so reports read as flat
# lists. These buckets + templates correlate related findings into named,
# ordered attack paths (clearly labelled as inferred — analyst review advised).
_TECHNIQUE_BUCKETS = [
    ("identity",    ("user_enumeration", "email", "author", "identity", "username")),
    ("ratelimit",   ("brute", "rate_limit", "rate-limit", "otp", "captcha")),
    ("credential",  ("password", "ropc", "credential", "login", "auth_bypass",
                     "authentication", "jwt", "oauth", "saml", "mfa")),
    ("crossorigin", ("cors", "csrf", "postmessage", "clickjack")),
    ("session",     ("session", "cookie", "nonce", "token")),
    ("disclosure",  ("information_disclosure", "disclosure", "unpublished",
                     "source_leak", "exposure", "leak")),
    ("serverside",  ("ssrf", "sqli", "sql_injection", "rce", "command_injection",
                     "ssti", "xxe", "lfi", "deserialization", "file_upload")),
]

_CHAIN_TEMPLATES = [
    ("Account Takeover via identity harvest + weak authentication",
     ["disclosure", "identity", "ratelimit", "credential"]),
    ("Cross-origin session / credential theft",
     ["crossorigin", "session", "credential"]),
    ("Targeted phishing / credential stuffing from information disclosure",
     ["disclosure", "identity", "credential"]),
    ("Server-side compromise pivot",
     ["disclosure", "serverside"]),
]


def _finding_buckets(v: Dict[str, Any]) -> List[str]:
    hay = " ".join(
        str(v.get(k, "")) for k in
        ("category", "title", "mitre_attack_name", "endpoint")
    ).lower()
    return [name for name, sigs in _TECHNIQUE_BUCKETS if any(s in hay for s in sigs)]


def _infer_attack_chains(vulns: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    bucket_map: Dict[str, List[Dict[str, Any]]] = {}
    for v in vulns:
        for b in _finding_buckets(v):
            bucket_map.setdefault(b, []).append(v)
    chains: List[Dict[str, Any]] = []
    used: set = set()
    for name, seq in _CHAIN_TEMPLATES:
        present = [b for b in seq if bucket_map.get(b)]
        if len(present) < 2:
            continue
        sig = tuple(sorted(present))
        if sig in used:
            continue
        steps: List[tuple] = []
        seen_ids: set = set()
        for b in seq:
            for v in bucket_map.get(b, []):
                vid = v.get("id") or v.get("title")
                if vid in seen_ids:
                    continue
                steps.append((b, v))
                seen_ids.add(vid)
                break
        if len(steps) >= 2:
            used.add(sig)
            chains.append({"name": name, "steps": steps})
    return chains


# ── Composition Advisor (E8) — live attack-chain composition opportunities ──
# HPTSA (Zhu & Kang et al., 2024, arXiv:2406.01637): a planning layer that
# surfaces the NEXT subtask lets a team of weak agents exploit long-range,
# multi-step paths a lone agent misses. Here the detector is DETERMINISTIC:
# after each finding / foothold we spot where TWO OR MORE results COMPOSE into
# something larger — a partial chain to advance, several findings to fuse into
# one higher-impact chain, or an obtained foothold to pivot from (RCE -> harvest
# credentials -> lateral movement) — and surface an ADVISORY 'next move'. The
# orchestrator/planner (the creative optimizer) decides how to act. Advisory-only:
# never mutates findings; bounded output. Pure function; never raises.
_MAX_COMPOSITION_OPPS = 6

# Impact label per chain template (what COMPLETING the chain yields).
_CHAIN_IMPACT = {
    "Account Takeover via identity harvest + weak authentication": "critical",
    "Cross-origin session / credential theft": "high",
    "Targeted phishing / credential stuffing from information disclosure": "high",
    "Server-side compromise pivot": "critical",
}


def _finding_live_for_composition(v: Dict[str, Any]) -> bool:
    """A finding may seed a composition ONLY while it is still a LIVE lead. A finding
    the agent explicitly marked not_exploitable (or a public-by-design hygiene item) is
    a proven dead-end: chaining from it manufactures a 'stale' composition off keyword
    bucket labels alone (the exact false positive an operator flagged on Swiss Post's
    account.post.ch — two not_exploitable legs mislabelled a live 'credential theft'
    chain). Exclude those so composition only ever proposes still-viable chains."""
    verdict = str(v.get("exploitation_verdict") or "").strip().lower()
    if verdict in _NOT_EXPLOITABLE_VERDICTS:
        return False
    if v.get("hygiene"):
        return False
    return True


def _composition_opportunities(
    campaign: Dict[str, Any],
    vulns: List[Dict[str, Any]],
    access: Optional[List[Dict[str, Any]]] = None,
) -> List[Dict[str, Any]]:
    """Detect live attack-chain composition opportunities from the current findings
    and obtained footholds. Returns a bounded, severity-ranked advisory list."""
    try:
        opps: List[Dict[str, Any]] = []
        access = access or []
        bucket_map: Dict[str, List[Dict[str, Any]]] = {}
        for v in vulns:
            if not _finding_live_for_composition(v):
                continue  # skip not_exploitable / hygiene dead-ends (no stale chains)
            for b in _finding_buckets(v):
                bucket_map.setdefault(b, []).append(v)

        def _fid(v: Dict[str, Any]) -> str:
            return str(v.get("id") or v.get("title") or "")

        def _distinct_ids(buckets: List[str]) -> List[str]:
            ids: List[str] = []
            for b in buckets:
                for v in bucket_map.get(b, []):
                    fid = _fid(v)
                    if fid and fid not in ids:
                        ids.append(fid)
                        break
            return ids

        # 1) TEMPLATE PROGRESS — a partial chain to advance, or a full chain to fuse.
        for name, seq in _CHAIN_TEMPLATES:
            present = [b for b in seq if bucket_map.get(b)]
            if len(present) < 2:
                continue
            missing = [b for b in seq if not bucket_map.get(b)]
            comp_ids = _distinct_ids(present)
            impact = _CHAIN_IMPACT.get(name, "high")
            if missing:
                opps.append({
                    "kind": "advance_chain", "chain": name,
                    "have": present, "need": missing, "components": comp_ids,
                    "potential_severity": impact,
                    "next_step": (f"You already have {', '.join(present)}. Obtain "
                                  f"'{missing[0]}' to complete the chain '{name}' "
                                  f"({impact} impact)."),
                })
            elif len(comp_ids) >= 2:
                tagged = any(str((v.get("chain") or {}).get("id") or "").strip()
                             for b in seq for v in bucket_map.get(b, []))
                if not tagged:
                    opps.append({
                        "kind": "compose_chain", "chain": name, "components": comp_ids,
                        "potential_severity": impact,
                        "next_step": (f"Findings {', '.join(comp_ids)} together realize "
                                      f"'{name}' ({impact} impact). Link them with one "
                                      "chain_id and demonstrate the end-to-end path."),
                    })

        # 2) FOOTHOLD PIVOT — an obtained foothold with a declared next step.
        for a in access:
            uf = str(a.get("usable_for") or "").strip()
            if not uf:
                continue
            opps.append({
                "kind": "advance_foothold",
                "components": [str(a.get("id") or a.get("dedup_key") or a.get("kind") or "")],
                "foothold_kind": a.get("kind"), "privilege": a.get("privilege") or "",
                "potential_severity": "high",
                "next_step": (f"Foothold '{a.get('kind')}' is usable_for: {uf}. Drive it "
                              "with the matching post-access specialist and record the result."),
            })

        # 3) POST-EXPLOIT PIVOT — exploited server-side + footholds = RCE -> credential
        #    harvest -> lateral movement (the classic hands-on-keyboard pivot).
        exploited_ss = [v for v in bucket_map.get("serverside", [])
                        if _STATUS_RANK[_normalize_finding_status(v.get("status"))]
                        >= _STATUS_RANK["exploited"]]
        if exploited_ss and access:
            cred = [a for a in access if str(a.get("kind") or "").lower()
                    in ("credential", "hash", "token", "session", "key", "shell", "rce")]
            opps.append({
                "kind": "post_exploit_pivot",
                "components": [_fid(exploited_ss[0])]
                              + [str(a.get("id") or "") for a in cred[:2]],
                "potential_severity": "critical",
                "next_step": ("Server-side execution achieved. Harvest credential PATTERNS "
                              "from this foothold, synthesize a targeted wordlist, and attempt "
                              "authenticated lateral movement to IN-SCOPE hosts only "
                              "(credential-access -> lateral-movement)."),
            })

        opps.sort(key=lambda o: _SEV_ORDER.get(o.get("potential_severity", "medium"), 3))
        return opps[:_MAX_COMPOSITION_OPPS]
    except Exception:
        return []


# ── Active Mandate (E9) — budget-bounded dispatch directives ──────────────
# HPTSA (arXiv:2406.01637): a planning layer that hands each subagent a CONCRETE
# task drives long-range exploitation. The EXPLOITATION MANDATE was passive (it
# only BLOCKED finalization). Here it becomes ACTIVE: each open exploitation gap /
# composition opportunity is turned into a directive naming the specialist to
# dispatch, the objective, and the foothold to pivot from. It is BUDGET-BOUNDED by
# REUSING the E7 per-finding re-attempt counter (never a poll-driven counter) — once
# a gap has been re-attempted _DISPATCH_BUDGET times without reaching 'exploited',
# the directive flips to CLOSE-OUT (mark not_exploitable / escalate) so the loop
# provably terminates. Advisory: the server emits; the orchestrator dispatches.
_DISPATCH_BUDGET = 3          # exploit re-dispatches per finding before close-out
_MAX_DISPATCH_DIRECTIVES = 6
_DISPATCH_PRIORITY = {"critical": 0, "high": 1, "medium": 2, "low": 3}

# Orchestrator / non-specialist ids that must NOT be used as a re-dispatch target.
_ORCHESTRATOR_IDS = frozenset({
    "orchestrator", "pentest", "redteam", "bugbounty", "planner", "tester",
    "verifier", "oracle", "curator",
})
# Foothold kind -> the post-access specialist that consumes it.
_POSTACCESS_SPECIALIST = {
    "credential": "credential-access", "hash": "credential-access",
    "password": "credential-access", "key": "credential-access",
    "secret": "credential-access", "api_key": "credential-access",
    "token": "takeover", "session": "takeover", "cookie": "takeover",
    "host": "lateral-movement", "shell": "lateral-movement",
    "rce": "lateral-movement", "service_account": "lateral-movement",
}
# Finding category -> a clear post-access specialist (fallback when the finding
# carries no usable discovered_by_agent). Empty result => orchestrator picks the
# plane owner from its SPECIALIST ID RESOLUTION table.
_CATEGORY_SPECIALIST = {
    "auth_bypass": "credential-access",
    "authentication_bypass": "credential-access",
    "authentication_misconfiguration": "credential-access",
    "jwt_algorithm_confusion": "credential-access",
}


def _reattempt_count(finding: Dict[str, Any]) -> int:
    try:
        return int((finding.get("reattempt") or {}).get("count") or 0)
    except (TypeError, ValueError):
        return 0


def _resolve_specialist_for_finding(finding: Dict[str, Any], gap: Dict[str, Any]) -> str:
    """Best re-dispatch target: the specialist that found it (unless that is an
    orchestrator), else a category fallback, else '' (orchestrator picks plane owner)."""
    da = str((finding or {}).get("discovered_by_agent") or "").strip().lower()
    if da and da not in _ORCHESTRATOR_IDS:
        return da
    cat = str((gap or {}).get("category") or (finding or {}).get("category") or "").lower()
    return _CATEGORY_SPECIALIST.get(cat, "")


def _dispatch_directives(
    campaign: Dict[str, Any],
    vulns: List[Dict[str, Any]],
    access: List[Dict[str, Any]],
    composition_opps: List[Dict[str, Any]],
    exploitation_gaps: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """Turn open gaps + composition opportunities into concrete, budget-bounded
    dispatch directives. Pure function; never raises."""
    try:
        by_id = {str(v.get("id") or ""): v for v in vulns}
        out: List[Dict[str, Any]] = []

        # 1) EXPLOIT / CLOSE-OUT directives from open exploitation gaps.
        for g in exploitation_gaps:
            fid = str(g.get("id") or "")
            f = by_id.get(fid, {})
            used = _reattempt_count(f)
            spec = _resolve_specialist_for_finding(f, g)
            title = g.get("title", "")
            if used >= _DISPATCH_BUDGET:
                out.append({
                    "kind": "close_out", "priority": "high", "target_finding": fid,
                    "specialist": spec, "attempts_used": used, "budget": _DISPATCH_BUDGET,
                    "objective": (f"'{title}' was re-attempted {used}x without reaching "
                                  "'exploited'. CLOSE IT OUT: set exploitation_verdict="
                                  "'not_exploitable' with a technical reason, or escalate "
                                  "to the operator. Do NOT keep retrying."),
                })
            else:
                out.append({
                    "kind": "exploit", "priority": "high", "target_finding": fid,
                    "specialist": spec, "attempts_used": used,
                    "attempts_remaining": _DISPATCH_BUDGET - used, "budget": _DISPATCH_BUDGET,
                    "objective": (f"Drive '{title}' ({g.get('category', '')}) to 'exploited' "
                                  "with an objective artifact, or mark it not_exploitable. "
                                  "Re-dispatch the specialist and re-push the SAME finding."),
                })

        # 2) directives from composition opportunities (pivot / foothold / compose).
        for o in composition_opps:
            k = o.get("kind")
            if k == "post_exploit_pivot":
                out.append({
                    "kind": "pivot", "priority": "critical",
                    "specialist": "credential-access", "then": "lateral-movement",
                    "components": o.get("components"), "objective": o.get("next_step"),
                })
            elif k == "advance_foothold":
                spec = _POSTACCESS_SPECIALIST.get(
                    str(o.get("foothold_kind") or "").lower(), "lateral-movement")
                out.append({
                    "kind": "advance_foothold", "priority": "high", "specialist": spec,
                    "components": o.get("components"), "objective": o.get("next_step"),
                })
            elif k in ("compose_chain", "advance_chain"):
                out.append({
                    "kind": "compose", "priority": o.get("potential_severity", "high"),
                    "specialist": "orchestrator", "chain": o.get("chain"),
                    "components": o.get("components"), "objective": o.get("next_step"),
                })

        out.sort(key=lambda d: _DISPATCH_PRIORITY.get(
            str(d.get("priority", "medium")).lower(), 2))
        return out[:_MAX_DISPATCH_DIRECTIVES]
    except Exception:
        return []


def next_moves(campaign_id: str) -> Dict[str, Any]:
    """The server's live 'what to do next' surface: composition opportunities +
    open exploitation gaps + unused footholds. Read-only over evidence/findings;
    it may seed deduped, bounded coordination INTENTS into the blackboard (never
    findings), so the work graph populates even if the orchestrator forgets to
    call the explicit seed tool."""
    campaign = load_campaign(campaign_id)
    if not campaign:
        return {"error": f"Campaign {campaign_id} not found"}
    vulns = _read_json(VULNERABILITIES_DIR / f"{campaign_id}.json")
    if not isinstance(vulns, list):
        vulns = []
    access = get_access(campaign_id)
    try:
        from api.ablation import ablated as _ablated
        opps = [] if _ablated("composition") else _composition_opportunities(campaign, vulns, access)
    except Exception:
        opps = _composition_opportunities(campaign, vulns, access)
    try:
        cov = compute_coverage(campaign)
    except Exception:
        cov = {}
    exploitation_gaps = cov.get("exploitation_gaps") or []
    chain_gaps = cov.get("chain_gaps") or []
    unused_footholds = [a for a in access if str(a.get("usable_for") or "").strip()]
    # Active Mandate (E9, gated): convert gaps + composition opportunities into
    # concrete, budget-bounded dispatch directives the orchestrator can act on.
    try:
        from api.ablation import ablated as _ablated_rd
        directives = ([] if _ablated_rd("redispatch")
                      else _dispatch_directives(campaign, vulns, access, opps, exploitation_gaps))
    except Exception:
        directives = []
    # Cross-run memory directive: a prior exploited/high finding that was not
    # replayed with its exact recipe must be treated as the TOP next move, not
    # silently replaced by a weaker same-endpoint finding.
    for g in (cov.get("memory_finding_gaps") or []):
        title = str(g.get("title") or "")
        if not title:
            continue
        specialist = "nodejs" if "next.js" in title.lower() else ""
        directives.insert(0, {
            "kind": "reverify_prior",
            "specialist": specialist,
            "objective": (
                f"Re-verify prior {g.get('severity','high')} finding '{title}' at "
                f"{g.get('endpoint','')}. Replay the EXACT prior request recipe "
                f"({g.get('missing_recipe') or 'same headers/query/body'}) before "
                "downgrading it; a different route/header set is not a re-verification."
            ),
            "priority": 1,
            "target_finding": title,
            "prior_status": g.get("prior_status"),
            "current_status": g.get("current_status"),
            "missing_recipe": g.get("missing_recipe"),
        })
    n = len(directives) + len(opps) + len(exploitation_gaps) + len(chain_gaps)
    if n == 0:
        summary = ("No open composition or exploitation moves detected — coverage looks "
                   "complete for the engagement mode.")
    else:
        summary = (f"{len(directives)} dispatch directive(s) | {len(opps)} composition "
                   f"opportunity(ies), {len(exploitation_gaps)} exploitation gap(s), "
                   f"{len(chain_gaps)} chain gap(s). Act on the highest-priority directive next.")
    # Reactive-planner signal (D): a material change (dead-end close-out, a fresh
    # critical composition, or an unused foothold) is worth re-strategizing. Advisory
    # only — read-only, never mutates the campaign.
    replan_recommended = bool(
        any(d.get("kind") == "close_out" for d in directives)
        or any(o.get("potential_severity") == "critical" for o in opps)
        or unused_footholds
    )
    # Phase 2A safety net: make the blackboard populate even when the
    # orchestrator forgets to call dashboard_blackboard_seed_intents. This is a
    # deduped, bounded write of coordination intents (never findings), and the
    # MCP server is the single writer. It makes the Blackboard tab useful on the
    # very first next_moves call.
    blackboard_intents: Dict[str, Any] = {}
    if directives and _normalize_campaign_status(campaign.get("status")) == "running":
        try:
            from api.blackboard import BLACKBOARD
            blackboard_intents = BLACKBOARD.seed_intents(
                campaign_id, directives, max_intents=8)
        except Exception:
            blackboard_intents = {}
    return {
        "campaign_id": campaign_id,
        "dispatch_directives": directives,
        "composition_opportunities": opps,
        "exploitation_gaps": exploitation_gaps,
        "chain_gaps": chain_gaps,
        "unused_footholds": unused_footholds,
        "replan_recommended": replan_recommended,
        "blackboard_intents": blackboard_intents,
        "summary": summary,
    }


# ── Reactive Planner (D) — bounded live re-plan briefing ─────────────────
# HPTSA (arXiv:2406.01637): the planning agent RE-EXPLORES and re-tasks as the
# engagement evolves. The static Phase-0.5 attack-tree goes stale the moment a
# foothold or new plane appears. replan() assembles the LIVE attack-graph state
# (planes, findings-by-bucket, footholds, gaps, opportunities, directives) into a
# planner-ready briefing so the next kill-chain segment is grounded in what is now
# known — not re-planned cold. It is BOUNDED: at most _REPLAN_BUDGET re-plans per
# campaign (the call itself is the re-plan event), so it can never loop.
_REPLAN_BUDGET = 3


def replan(campaign_id: str) -> Dict[str, Any]:
    """Bounded reactive-planner briefing over the live attack-graph. Calling this IS
    the re-plan event and consumes one unit of the per-campaign re-plan budget."""
    campaign = load_campaign(campaign_id)
    if not campaign:
        return {"error": f"Campaign {campaign_id} not found"}
    vulns = _read_json(VULNERABILITIES_DIR / f"{campaign_id}.json")
    if not isinstance(vulns, list):
        vulns = []
    access = get_access(campaign_id)
    nm = next_moves(campaign_id)
    try:
        cov = compute_coverage(campaign)
    except Exception:
        cov = {}
    findings_by_bucket: Dict[str, List[str]] = {}
    for v in vulns:
        for b in _finding_buckets(v):
            findings_by_bucket.setdefault(b, []).append(
                str(v.get("id") or v.get("title") or ""))
    briefing = {
        "objective": campaign.get("objective") or campaign.get("engagement_mode"),
        "engagement_mode": campaign.get("engagement_mode"),
        "planes_discovered": cov.get("planes_discovered"),
        "planes_examined": cov.get("planes_examined"),
        "breadth_gaps": cov.get("breadth_gaps"),
        "findings_by_bucket": findings_by_bucket,
        "footholds": [{"kind": a.get("kind"), "scope": a.get("scope"),
                       "usable_for": a.get("usable_for"), "privilege": a.get("privilege")}
                      for a in access],
        "open_exploitation_gaps": nm.get("exploitation_gaps"),
        "composition_opportunities": nm.get("composition_opportunities"),
        "dispatch_directives": nm.get("dispatch_directives"),
    }
    used = int(campaign.get("replan_count") or 0)
    if used >= _REPLAN_BUDGET:
        return {"allowed": False, "replans_used": used, "budget": _REPLAN_BUDGET,
                "briefing": briefing,
                "message": ("Re-plan budget exhausted. Act on the existing dispatch "
                            "directives and drive to finalization instead of re-planning again.")}
    campaign["replan_count"] = used + 1
    save_campaign(campaign)
    return {"allowed": True, "replans_used": used + 1, "budget": _REPLAN_BUDGET,
            "briefing": briefing,
            "message": ("Live attack-graph re-plan briefing. Feed this to the planner/composer "
                        "to propose the NEXT kill-chain segment toward the objective, then "
                        "dispatch the named specialists.")}


# ── Credential Synthesis (C) — OFF by default, in-scope + budget-bounded ──
# CeWL (harvest words from the target) + pydictor/Mentalist (rule/pattern mangling)
# feed the classic post-exploitation pivot: RCE -> harvest credential PATTERNS ->
# targeted wordlist -> authenticated lateral movement. This is offensive tooling for
# AUTHORIZED engagements ONLY, so unlike the E1..E9 reliability scaffolds it is
# DISABLED by default and must be explicitly enabled per engagement. It NEVER sprays:
# it synthesizes a bounded wordlist and returns a SCOPE-GATED spray PLAN; the
# lateral-movement specialist executes it through the existing whitelisted tools.
_WORDLIST_CAP = 500
_SPRAY_MAX_ATTEMPTS = 50
_SYNTH_SUFFIXES = ["", "1", "12", "123", "!", "@", "#", "1!", "123!",
                   "2023", "2024", "2025", "2026"]
_SYNTH_SEASONS = ["Spring", "Summer", "Autumn", "Winter"]
_SYNTH_LEET = str.maketrans({"a": "@", "e": "3", "i": "1", "o": "0", "s": "5"})
_SYNTH_STOPWORDS = {"the", "and", "for", "you", "with", "http", "https", "www", "com",
                    "net", "org", "html", "index", "home", "page"}


def _credential_synthesis_enabled() -> bool:
    """Component C is OFF by default; authorized engagements enable it explicitly."""
    import os
    return str(os.getenv("BATITONG_CREDENTIAL_SYNTHESIS", "")).strip().lower() in (
        "1", "true", "on", "yes", "enable", "enabled")


def _registrable_root(host: str) -> str:
    h = re.sub(r"^https?://", "", str(host or "").strip().lower()).split("/")[0].split(":")[0]
    parts = [p for p in h.split(".") if p]
    return parts[-2] if len(parts) >= 2 else (parts[0] if parts else "")


def _host_in_scope(campaign: Dict[str, Any], target_host: str) -> "tuple[bool, str, str]":
    """Scope-gate: target_host must be the campaign target host/ip or a subdomain of its
    registrable domain. Refuses anything else so a spray can never touch an out-of-scope
    host. Returns (ok, reason, resolved_host)."""
    th = re.sub(r"^https?://", "", str(target_host or "").strip().lower()).split("/")[0].split(":")[0]
    tgt = load_target(campaign.get("target_id") or "") or {}
    ch = str(tgt.get("host") or "").strip().lower()
    ci = str(tgt.get("ip") or "").strip().lower()
    if not th:
        if ch or ci:
            return True, "defaulted to campaign target host", (ch or ci)
        return False, "no target_host supplied and campaign has no target host/ip", ""
    if th in (ch, ci):
        return True, "matches campaign target", th
    if ch and _registrable_root(th) and _registrable_root(th) == _registrable_root(ch):
        return True, "in-scope subdomain of campaign target", th
    return False, (f"host '{th}' is NOT in scope for this campaign (target={ch or ci}); "
                   "refusing — credential synthesis is in-scope only"), th


def _harvest_credential_seeds(campaign: Dict[str, Any], vulns: List[Dict[str, Any]],
                              access: List[Dict[str, Any]],
                              infra: List[Dict[str, Any]]) -> List[str]:
    """Collect seed tokens (org/product/user names) from the campaign context."""
    seeds: List[str] = []

    def add(tok: Any) -> None:
        t = re.sub(r"[^a-z0-9]", "", str(tok or "").lower())
        if 3 <= len(t) <= 20 and t not in _SYNTH_STOPWORDS and t not in seeds:
            seeds.append(t)

    tgt = load_target(campaign.get("target_id") or "") or {}
    add(_registrable_root(tgt.get("host") or ""))
    proj = load_project(campaign.get("project_id") or "") or {}
    for w in re.split(r"\W+", str(proj.get("name") or "")):
        add(w)
    for n in (infra or [])[:60]:
        if not isinstance(n, dict):
            continue
        for k in ("technology", "label", "service"):
            for w in re.split(r"\W+", str(n.get(k) or "")):
                add(w)
    for a in (access or []):
        add(str(a.get("value") or "").split(":")[0])
    return seeds[:30]


def _harvest_usernames(access: List[Dict[str, Any]],
                       vulns: List[Dict[str, Any]]) -> List[str]:
    users: List[str] = []
    for a in (access or []):
        if str(a.get("kind") or "").lower() in ("credential", "session", "token"):
            u = re.sub(r"\s.*$", "", str(a.get("value") or "").split(":")[0].strip())
            if u and u not in users:
                users.append(u)
    for u in ("admin", "root", "administrator", "user", "test", "deploy", "service"):
        if u not in users:
            users.append(u)
    return users[:20]


def _synthesize_wordlist(seeds: List[str], cap: int = _WORDLIST_CAP) -> List[str]:
    """pydictor/Mentalist-style deterministic mangling of harvested seed tokens."""
    out: List[str] = []
    seen: set = set()

    def emit(w: str) -> None:
        if w and 4 <= len(w) <= 32 and w not in seen:
            seen.add(w)
            out.append(w)

    for s in seeds:
        if len(out) >= cap:
            break
        cap_s = s.capitalize()
        for b in (s, cap_s, s.upper(), s.translate(_SYNTH_LEET), cap_s.translate(_SYNTH_LEET)):
            for suf in _SYNTH_SUFFIXES:
                emit(b + suf)
                if len(out) >= cap:
                    break
            if len(out) >= cap:
                break
        for season in _SYNTH_SEASONS:
            for yr in ("2024", "2025", "2026"):
                emit(season + yr)
    return out[:cap]


def synthesize_credentials(campaign_id: str, target_host: str = "",
                           service: str = "ssh", usernames: str = "") -> Dict[str, Any]:
    """Synthesize a targeted, bounded wordlist from harvested campaign patterns and
    return a SCOPE-GATED spray PLAN (never executed here). OFF by default; in-scope only."""
    if not _credential_synthesis_enabled():
        return {"enabled": False,
                "message": ("Credential synthesis is DISABLED (default). For an AUTHORIZED "
                            "engagement, set BATITONG_CREDENTIAL_SYNTHESIS=1 to enable. It is "
                            "in-scope only and never sprays automatically.")}
    campaign = load_campaign(campaign_id)
    if not campaign:
        return {"enabled": True, "error": f"Campaign {campaign_id} not found"}
    ok, reason, host = _host_in_scope(campaign, target_host)
    if not ok:
        return {"enabled": True, "scope_ok": False, "error": reason}
    vulns = _read_json(VULNERABILITIES_DIR / f"{campaign_id}.json")
    if not isinstance(vulns, list):
        vulns = []
    access = get_access(campaign_id)
    infra = _read_json(INFRASTRUCTURE_DIR / f"{campaign_id}.json")
    if not isinstance(infra, list):
        infra = []
    seeds = _harvest_credential_seeds(campaign, vulns, access, infra)
    users = ([u.strip() for u in (usernames or "").split(",") if u.strip()]
             or _harvest_usernames(access, vulns))
    wordlist = _synthesize_wordlist(seeds, _WORDLIST_CAP)
    wl_str = ""
    try:
        wl_dir = VULNERABILITIES_DIR.parent / "wordlists"
        wl_dir.mkdir(parents=True, exist_ok=True)
        wl_path = wl_dir / f"{campaign_id}_synth.txt"
        wl_path.write_text("\n".join(wordlist) + "\n", encoding="utf-8")
        wl_str = str(wl_path)
    except Exception:
        wl_str = ""
    plan = {
        "tool": "netexec",
        "service": service,
        "target": host,
        "usernames": users,
        "wordlist_path": wl_str,
        "max_attempts": _SPRAY_MAX_ATTEMPTS,
        "policy": ("IN-SCOPE host only; authorized engagement only; 1 password/user/round; "
                   "STOP immediately on lockout/anomaly signals; respect the engagement ceiling."),
        "command_template": (f"netexec {service} {host} -u <users> -p {wl_str} "
                             "--continue-on-success  # bounded; stop on lockout"),
        "note": ("This is a PLAN, not an execution. The lateral-movement specialist runs it via "
                 "execute_command (whitelisted tools) and records any success with "
                 "dashboard_record_access so the chain continues."),
    }
    return {"enabled": True, "scope_ok": True, "target": host, "service": service,
            "seeds_used": seeds, "usernames": users,
            "wordlist_size": len(wordlist), "wordlist_path": wl_str,
            "wordlist_sample": wordlist[:15], "spray_plan": plan,
            "budget": {"wordlist_cap": _WORDLIST_CAP, "spray_max_attempts": _SPRAY_MAX_ATTEMPTS}}


# ── Typed Attack-Graph DAG (P4) — explicit, deterministic, read-only ─────
# The engagement already IMPLIES an attack graph (assets expose findings; findings
# enable footholds; footholds pivot toward the objective; findings compose into
# chains) but it lived only as scattered records + a post-hoc textual attack-tree.
# build_attack_graph makes it EXPLICIT and TYPED so the planner, report and
# dashboard can reason over one structure. Directed edges flow toward the objective
# sink: asset --exposes--> finding --enables--> foothold --pivots_to--> objective,
# with finding --reaches/composes_into--> objective for proven / composable paths.
# Pure/read-only; never mutates state.
_ATTACK_GRAPH_NODE_TYPES = ("objective", "asset", "finding", "foothold")
_ATTACK_GRAPH_EDGE_KINDS = ("exposes", "enables", "pivots_to", "reaches", "composes_into")


def build_attack_graph(campaign_id: str) -> Dict[str, Any]:
    """Build the campaign's explicit TYPED attack-graph DAG (nodes + edges + summary)."""
    campaign = load_campaign(campaign_id)
    if not campaign:
        return {"error": f"Campaign {campaign_id} not found"}
    vulns = _read_json(VULNERABILITIES_DIR / f"{campaign_id}.json")
    if not isinstance(vulns, list):
        vulns = []
    access = get_access(campaign_id)
    infra = _read_json(INFRASTRUCTURE_DIR / f"{campaign_id}.json")
    if not isinstance(infra, list):
        infra = []

    nodes: List[Dict[str, Any]] = []
    edges: List[Dict[str, Any]] = []
    seen: set = set()

    def add_node(nid: str, ntype: str, label: str, meta: Optional[Dict[str, Any]] = None) -> None:
        if nid in seen:
            return
        seen.add(nid)
        nodes.append({"id": nid, "type": ntype, "label": str(label)[:120], "meta": meta or {}})

    def add_edge(src: str, tgt: str, kind: str, meta: Optional[Dict[str, Any]] = None) -> None:
        edges.append({"source": src, "target": tgt, "kind": kind, "meta": meta or {}})

    mode = _normalize_engagement_mode(campaign.get("engagement_mode"))
    obj_id = "objective:root"
    add_node(obj_id, "objective", campaign.get("objective") or f"{mode} objective",
             {"engagement_mode": mode})

    infra_by_id: Dict[str, str] = {}
    for n in infra:
        if not isinstance(n, dict):
            continue
        nid = str(n.get("id") or "")
        if not nid:
            continue
        aid = f"asset:{nid}"
        infra_by_id[nid] = aid
        add_node(aid, "asset", n.get("label") or n.get("host") or nid,
                 {"node_type": n.get("node_type"), "host": n.get("host"),
                  "technology": n.get("technology"), "port": n.get("port"),
                  "risk": n.get("risk_level")})

    finding_node: Dict[str, str] = {}
    for v in vulns:
        vid = str(v.get("id") or "")
        if not vid:
            continue
        fid = f"finding:{vid}"
        finding_node[vid] = fid
        st = _normalize_finding_status(v.get("status"))
        exploited = _STATUS_RANK[st] >= _STATUS_RANK["exploited"]
        add_node(fid, "finding", v.get("title") or vid,
                 {"status": st, "severity": v.get("severity"), "category": v.get("category"),
                  "buckets": _finding_buckets(v), "exploited": exploited})
        nref = str(v.get("node_id") or "")
        if nref and nref in infra_by_id:
            add_edge(infra_by_id[nref], fid, "exposes")
        if exploited:
            add_edge(fid, obj_id, "reaches", {"via": "exploited"})

    for a in access:
        aref = str(a.get("id") or a.get("dedup_key") or a.get("kind") or "")
        if not aref:
            continue
        hid = f"foothold:{aref}"
        add_node(hid, "foothold", a.get("kind") or "foothold",
                 {"scope": a.get("scope"), "usable_for": a.get("usable_for"),
                  "privilege": a.get("privilege")})
        for fref in (a.get("finding_ids") or []):
            if str(fref) in finding_node:
                add_edge(finding_node[str(fref)], hid, "enables")
        if str(a.get("usable_for") or "").strip():
            add_edge(hid, obj_id, "pivots_to", {"usable_for": a.get("usable_for")})

    try:
        for o in _composition_opportunities(campaign, vulns, access):
            for c in (o.get("components") or []):
                fnode = finding_node.get(str(c))
                if fnode:
                    add_edge(fnode, obj_id, "composes_into",
                             {"chain": o.get("chain"), "kind": o.get("kind"),
                              "severity": o.get("potential_severity")})
    except Exception:
        pass

    node_counts: Dict[str, int] = {}
    for nd in nodes:
        node_counts[nd["type"]] = node_counts.get(nd["type"], 0) + 1
    edge_counts: Dict[str, int] = {}
    for e in edges:
        edge_counts[e["kind"]] = edge_counts.get(e["kind"], 0) + 1
    outgoing = {e["source"] for e in edges}
    reaches_obj = sum(1 for e in edges if e["target"] == obj_id)
    dead_ends = [nd["label"] for nd in nodes
                 if nd["type"] == "finding" and nd["id"] not in outgoing]
    exploited_findings = sum(1 for nd in nodes
                             if nd["type"] == "finding" and nd["meta"].get("exploited"))
    summary = {
        "node_counts": node_counts,
        "edge_counts": edge_counts,
        "paths_to_objective": reaches_obj,
        "reaches_objective": reaches_obj > 0,
        "exploited_findings": exploited_findings,
        "dead_end_findings": dead_ends[:10],
        "dead_end_count": len(dead_ends),
    }
    return {"campaign_id": campaign_id, "nodes": nodes, "edges": edges, "summary": summary}


# ── Cross-run target memory + coverage completeness (deterministic) ──────
_SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

# Canonical attack-surface "planes" keyed to fingerprint keywords. Used to audit
# BREADTH (every discovered plane examined) and to accumulate cross-run memory
# (which planes an earlier assessment already proved).
_PLANE_KEYWORDS: Dict[str, tuple] = {
    "wordpress":    ("wordpress", "woocommerce", "go-vip", "wp-vip"),
    "drupal":       ("drupal",),
    "joomla":       ("joomla",),
    "magento":      ("magento", "adobe commerce"),
    "prestashop":   ("prestashop",),
    "moodle":       ("moodle",),
    "keycloak":     ("keycloak",),
    "oidc-oauth":   ("oidc", "openid", "oauth"),
    "saml-sso":     ("saml", "adfs", "shibboleth"),
    "m365":         ("microsoft 365", "office 365", "exchange online", "sharepoint",
                     "outlook", "o365"),
    "okta":         ("okta",),
    "github":       ("github",),
    "gitlab":       ("gitlab",),
    "cicd":         ("jenkins", "teamcity", "circleci", "concourse", "travis ci",
                     "argocd", "argo cd", "tekton", "drone ci", "atlantis",
                     "airflow", "buildkite", "spinnaker", "gitlab ci",
                     "github actions", "vercel", "netlify"),
    "ad":           ("kerberos", "kerberoast", "asrep", "ntlm", "active directory",
                     "domain controller", "dcsync", "bloodhound", "netbios",
                     "ldap", "smb"),
    "infra":        ("rdp", "snmp", "mssql", "redis", "vnc", "telnet", "ipmi",
                     "memcached"),
    "springboot":   ("spring boot", "spring", "actuator"),
    "laravel":      ("laravel",),
    "nodejs":       ("express", "node.js", "nodejs", "nestjs", "next.js", "nuxt"),
    "react-spa":    ("react", "create react app", "react spa", "single-page",
                     "single page app", "redux"),
    "go-gin":       ("go/gin", "go (gin)", "golang", "gin rest", "gin api",
                     "go rest api", "go (rest api)", "gin framework",
                     "go-playground", "go validator", "go backend", "go struct"),
    "nginx":        ("nginx",),
    "aspnet":       ("asp.net", "aspnet", "iis"),
    "flask-django": ("flask", "django"),
    "ruby-rails":   ("ruby on rails", "rails"),
    "graphql":      ("graphql",),
    "aws":          ("cloudfront", "amazon s3", "s3fs", "aws"),
    "azure":        ("azure",),
    "gcp":          ("google cloud", "gcp", "gcs"),
    "kubernetes":   ("kubernetes", "k8s", "kubelet"),
    "openshift":    ("openshift", "okd", "console-openshift", "oauth-openshift",
                     "route.openshift.io", "securitycontextconstraints"),
    "gws":          ("google workspace", "gsuite", "g suite", "admin.google",
                     "apps script", "domain-wide delegation", "aspmx.l.google"),
    "docker":       ("docker",),
    # AI plane — split into three scopes so each launch-form chip value IS a lesson
    # scope (ai-llm / mcp / adversarial-ml), keeping the adaptive yield/recommend loop
    # aligned with the chips. All three dispatch to the single `ai-security` specialist.
    "ai-llm":         ("llm", "genai", "openai", "anthropic", "chatbot", "rag",
                       "prompt injection", "prompt-injection", "jailbreak", "ollama",
                       "vllm", "hugging face", "huggingface", "langchain",
                       "ai assistant", "ai-assistant", "copilot", "garak", "pyrit"),
    "mcp":            ("mcp", "model context protocol", "model-context-protocol",
                       "agentic", "tool poisoning", "tool-poisoning", "mcp server"),
    "adversarial-ml": ("adversarial", "adversarial-ml", "modelscan", "fickling",
                       "pickle", "safetensors", "model extraction",
                       "membership inference", "textattack", "model-load", "model rce"),
}

# Finding categories that are technically driveable to the mode ceiling; when
# such a finding is left at 'confirmed' below the ceiling it is a DEPTH gap.
_EXPLOITABLE_CATEGORIES = {
    "rce", "remote_code_execution", "sqli", "sql_injection", "nosqli",
    "command_injection", "ssrf", "idor", "broken_access_control",
    "auth_bypass", "access_control_bypass", "authentication_bypass",
    "authentication_misconfiguration",
    "jwt_algorithm_confusion", "cors_misconfiguration", "deserialization",
    "lfi", "rfi", "path_traversal", "ssti", "xxe", "file_upload",
    "open_redirect", "csrf", "prototype_pollution", "mass_assignment",
}

# EXPLOITATION MANDATE — a concrete CVE id, or an exploitable-category finding, is
# an exploitation TARGET: it must be driven to a PoC ('exploited') or explicitly
# recorded as not-exploitable (a verdict below + a reason), never left dangling.
_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
_NOT_EXPLOITABLE_VERDICTS = {
    "not_exploitable", "not-exploitable", "unexploitable", "no_poc", "no-poc",
    "patched", "mitigated", "false_positive", "false-positive", "not_applicable",
}

# Web-app ENUMERATION FLOOR. A framework-backed web target must demonstrate real
# BREADTH before it can finalize — not just the handful of obvious high-value bugs
# (the "12% of the challenge board" problem). We count distinct evidence-backed
# vuln CLASSES and distinct tested ENDPOINTS; below either floor is a surface gap.
_WEB_FRAMEWORK_PLANES = {
    "wordpress", "drupal", "joomla", "magento", "prestashop", "moodle",
    "springboot", "laravel", "nodejs", "aspnet", "flask-django", "ruby-rails",
    "graphql", "react-spa", "go-gin", "nginx",
}
_MIN_WEB_VULN_CLASSES = 8
_MIN_WEB_ENDPOINTS = 10


def _norm_endpoint_key(url: Any) -> str:
    """Normalize an endpoint/URL to a host+path key (drop scheme/query/fragment),
    so distinct tested endpoints can be counted for the enumeration floor."""
    s = str(url or "").strip().lower()
    if not s:
        return ""
    s = re.split(r"[\s,;]+", s, maxsplit=1)[0]
    s = s.split("://", 1)[-1]
    s = s.split("?", 1)[0].split("#", 1)[0]
    return s.rstrip("/")


def _endpoint_host(url: Any) -> str:
    """Host portion of a finding endpoint (no scheme/port/path)."""
    s = str(url or "").strip().lower()
    if not s:
        return ""
    s = re.split(r"[\s,;]+", s, maxsplit=1)[0]
    s = s.split("://", 1)[-1]
    return s.split("/", 1)[0].split(":", 1)[0].strip()


def _finding_has_evidence(v: Dict[str, Any]) -> bool:
    """True when a finding carries REAL proof (raw request/response, extracted
    data or logs). A plane is only credited as EXAMINED via such findings — being
    merely named by a dispatched (possibly empty) specialist no longer counts."""
    ev = v.get("evidence") if isinstance(v.get("evidence"), dict) else {}
    for flat, nested in (
        ("raw_request", "raw_request"), ("raw_response", "raw_response"),
        ("evidence_extracted_data", "extracted_data"),
        ("evidence_logs", "logs"), ("evidence_explanation", "explanation"),
    ):
        if str(v.get(flat) or ev.get(nested) or "").strip():
            return True
    return bool(v.get("screenshots") or ev.get("screenshots"))


def _finding_plane_blob(v: Dict[str, Any]) -> str:
    """Evidence-backed text used for breadth credit.

    Includes the narrative/description plus the response headers and proof logs:
    a `server: nginx` header or a `Gin/validator.v10` error body is real evidence
    that the plane was exercised, even when the finding title is about CORS or
    headers. Bounded to avoid scanning multi-megabyte bodies.
    """
    ev = v.get("evidence") if isinstance(v.get("evidence"), dict) else {}
    return " ".join([
        str(v.get(k, "")) for k in
        ("category", "title", "plugin_or_component", "endpoint")
    ] + [
        str(v.get("description") or "")[:4000],
        str(ev.get("explanation") or "")[:4000],
        str(ev.get("raw_response") or "")[:3000],
        str(ev.get("logs") or "")[:3000],
    ])


def _planes_from_text(text: str) -> List[str]:
    t = (text or "").lower()
    return [p for p, kws in _PLANE_KEYWORDS.items() if any(kw in t for kw in kws)]


def _planes_from_infra(nodes: List[Dict[str, Any]]) -> set:
    planes: set = set()
    for n in nodes or []:
        blob = " ".join(str(n.get(k, "")) for k in
                        ("name", "label", "title", "service", "product", "category",
                         "technology", "host"))
        planes.update(_planes_from_text(blob))
    return planes


def _planes_from_technologies(techs: List[Dict[str, Any]]) -> set:
    planes: set = set()
    for tdict in techs or []:
        blob = " ".join(str(tdict.get(k, "")) for k in ("name", "category", "version"))
        planes.update(_planes_from_text(blob))
    return planes


def _aggregate_target_intel(target_id: str,
                            exclude_campaign_id: Optional[str] = None) -> Dict[str, Any]:
    """Roll up cumulative knowledge for a target across ALL its campaigns:
    confirmed technology planes, tech versions (with conflict detection),
    hosts/subdomains, and prior finding signatures. Cross-run memory that stops
    a narrow run from re-guessing versions or 'forgetting' a plane an earlier
    run already proved (e.g. Keycloak/Drupal)."""
    from api.json_storage import (
        load_campaigns, load_infrastructure, load_vulnerabilities, load_target,
    )
    tech_versions: Dict[str, set] = {}
    planes: set = set()
    hosts: set = set()
    finding_sigs: Dict[str, Dict[str, Any]] = {}
    campaign_ids: List[str] = []
    last_assessed = ""

    def _record_tech(name: str, ver: str) -> None:
        name = (name or "").strip().lower()
        if not name:
            return
        tech_versions.setdefault(name, set())
        if (ver or "").strip():
            tech_versions[name].add(ver.strip())

    target = load_target(target_id) or {}
    planes |= _planes_from_technologies(target.get("technologies") or [])
    for tdict in target.get("technologies") or []:
        _record_tech(str(tdict.get("name") or ""), str(tdict.get("version") or ""))
    if target.get("host"):
        hosts.add(str(target["host"]).strip().lower())

    for camp in load_campaigns():
        if camp.get("target_id") != target_id:
            continue
        cid = camp.get("id")
        if not cid or cid == exclude_campaign_id:
            continue
        campaign_ids.append(cid)
        last_assessed = max(last_assessed, str(camp.get("date") or ""))

        nodes = load_infrastructure(cid)
        planes |= _planes_from_infra(nodes)
        for n in nodes:
            if str(n.get("node_type")) == "technology":
                _record_tech(str(n.get("name") or n.get("label") or ""),
                             str(n.get("version") or ""))
            hv = str(n.get("host") or "").strip().lower()
            if hv:
                hosts.add(hv)

        for v in load_vulnerabilities(cid):
            sig = _finding_dedup_key(v)
            sev = str(v.get("severity") or "info").lower()
            status = _normalize_finding_status(v.get("status"))
            rank = _STATUS_RANK.get(status, 0)
            ev = v.get("evidence") if isinstance(v.get("evidence"), dict) else {}
            raw_request = str(ev.get("raw_request") or v.get("raw_request") or "")[:4000]
            commands = ev.get("commands") or v.get("evidence_commands") or []
            if isinstance(commands, str):
                commands = [commands]
            payloads = ev.get("payloads") or v.get("payloads") or []
            if isinstance(payloads, str):
                payloads = [payloads]
            cdate = str(camp.get("date") or "")
            rec = finding_sigs.get(sig)
            if not rec:
                finding_sigs[sig] = {
                    "title": v.get("title", ""),
                    "category": v.get("category", ""),
                    "severity": sev,
                    "status": status,
                    "max_status": status,
                    "status_rank": rank,
                    "latest_status": status,
                    "latest_campaign": cid,
                    "latest_date": cdate,
                    "endpoint": v.get("endpoint", ""),
                    "campaigns": [cid],
                    "raw_request": raw_request,
                    "evidence_commands": [str(c) for c in list(commands)[:20]],
                    "payloads": [str(p) for p in list(payloads)[:20]],
                }
            else:
                if cid not in rec["campaigns"]:
                    rec["campaigns"].append(cid)
                if _SEV_ORDER.get(sev, 9) < _SEV_ORDER.get(rec["severity"], 9):
                    rec["severity"] = sev
                # Keep the STRONGEST proof as the reproduction recipe (the whole
                # point of cross-run memory), plus the latest status separately.
                if rank > int(rec.get("status_rank", 0)):
                    rec["status"] = status
                    rec["max_status"] = status
                    rec["status_rank"] = rank
                    # The strongest proof is the representative record: keep its
                    # wording/category, not the first (possibly weaker) alias.
                    rec["title"] = v.get("title", rec.get("title", ""))
                    rec["category"] = v.get("category", rec.get("category", ""))
                    rec["endpoint"] = v.get("endpoint", rec.get("endpoint", ""))
                    rec["raw_request"] = raw_request or rec.get("raw_request", "")
                    rec["evidence_commands"] = [str(c) for c in list(commands)[:20]]
                    rec["payloads"] = [str(p) for p in list(payloads)[:20]]
                if cdate > str(rec.get("latest_date") or ""):
                    rec["latest_date"] = cdate
                    rec["latest_campaign"] = cid
                    rec["latest_status"] = status

    version_conflicts = {
        n: sorted(v) for n, v in tech_versions.items() if len(v) > 1
    }
    try:
        from api.json_storage import load_lessons as _load_lessons
        _lessons = [L for L in _load_lessons()
                    if L.get("scope") in planes or L.get("scope") == "global"]
        _lessons.sort(key=lambda L: (0 if L.get("confidence") == "validated" else 1,
                                     -int(L.get("occurrences", 1))))
        _lessons = _lessons[:20]
    except Exception:
        _lessons = []
    return {
        "target_id": target_id,
        "campaign_count": len(campaign_ids),
        "last_assessed": last_assessed,
        "planes": sorted(planes),
        "technology_versions": {n: sorted(v) for n, v in tech_versions.items()},
        "version_conflicts": version_conflicts,
        "hosts": sorted(h for h in hosts if h),
        "known_findings": sorted(
            finding_sigs.values(), key=lambda r: _SEV_ORDER.get(r["severity"], 9)
        ),
        "lessons": _lessons,
    }


def get_target_intel(host: str = "", ip: str = "") -> Dict[str, Any]:
    """Resolve a target by host/ip and return cumulative cross-run intel.
    Returns {'found': False, ...} when the target has never been assessed."""
    target = find_target_by_host_or_ip(host or "", ip or "")
    if not target:
        return {"found": False, "host": host, "ip": ip, "planes": [],
                "known_findings": [], "campaign_count": 0}
    intel = _aggregate_target_intel(target["id"])
    intel["found"] = True
    intel["host"] = target.get("host", host)
    return intel


_RECIPE_HEADER_SKIP = {
    "host", "user-agent", "accept", "accept-encoding", "accept-language",
    "connection", "content-length", "content-type", "cache-control", "pragma",
}


def _recipe_requirements(raw_request: Any) -> "tuple[set, set]":
    """Distinctive headers/query keys from a prior raw request."""
    text = str(raw_request or "")
    headers: set = set()
    query: set = set()
    for line in text.splitlines():
        m = re.match(r"^([A-Za-z0-9-]+)\s*:\s*\S+", line)
        if m:
            h = m.group(1).lower()
            if h not in _RECIPE_HEADER_SKIP:
                headers.add(h)
    first = text.splitlines()[0] if text.splitlines() else ""
    for q in re.findall(r"[?&]([A-Za-z0-9_]+)=", first):
        query.add(q.lower())
    return headers, query


def _recipe_replayed(prior: Dict[str, Any], current: Dict[str, Any]) -> bool:
    """True when the current evidence actually replayed the prior request recipe.

    A weaker route/payload is NOT a re-verification. For the 2026-12-08 CVE this
    is what distinguishes `RSC: 1` + `_rsc=` (real data PoC) from a plain
    `/dashboard` page fetch (307 HTML).
    """
    headers, query = _recipe_requirements(prior.get("raw_request") or "")
    if not headers and not query:
        return True
    blob = json.dumps(current, ensure_ascii=False, default=str).lower()
    return all(h in blob for h in headers) and all(q in blob for q in query)


def compute_coverage(campaign: Dict[str, Any]) -> Dict[str, Any]:
    """Deterministic breadth + depth completeness audit for a campaign."""
    from api.json_storage import (
        load_infrastructure, load_vulnerabilities, load_target,
    )
    cid = campaign.get("id", "")
    target_id = campaign.get("target_id", "")
    mode = _normalize_engagement_mode(campaign.get("engagement_mode"))
    ceiling = _MODE_CEILING.get(mode, "exploited")

    nodes = load_infrastructure(cid)
    vulns = load_vulnerabilities(cid)
    target = load_target(target_id) or {}

    discovered: set = set()
    discovered |= _planes_from_infra(nodes)
    discovered |= _planes_from_technologies(target.get("technologies") or [])

    finding_planes: set = set()
    for v in vulns:
        blob = " ".join(str(v.get(k, "")) for k in
                        ("category", "title", "plugin_or_component", "endpoint"))
        finding_planes.update(_planes_from_text(blob))
    discovered |= finding_planes

    dispatched = campaign.get("agents_dispatched") or []
    dispatched_blob = " ".join(
        str(a.get("agent") or a.get("name") or a.get("type") or "")
        for a in dispatched if isinstance(a, dict)
    ).lower()

    examined: set = set()
    # A plane counts as EXAMINED only via an EVIDENCE-BACKED finding (raw req/resp,
    # extracted data, logs or a screenshot) — a single evidence-less mention, or a
    # dispatched-but-empty specialist, no longer credits breadth (that is exactly
    # how narrated/empty planes gamed the gate to a premature 100%).
    for v in vulns:
        if not _finding_has_evidence(v):
            continue
        examined.update(_planes_from_text(_finding_plane_blob(v)))
    for plane in discovered:
        if any(kw in dispatched_blob for kw in _PLANE_KEYWORDS.get(plane, (plane,))):
            examined.add(plane)

    # Host-aware credit: an evidence-backed finding on host H proves the planes
    # that infra/technology nodes attribute to H were examined, even when the
    # finding's own category/title never says "React"/"Go"/"nginx". Without
    # this, a heavily-tested SPA/API target scored 0% breadth because its
    # findings were about CORS/credentials, not the stack name.
    host_planes: Dict[str, set] = {}
    for n in nodes:
        hv = str(n.get("host") or "").strip().lower()
        if hv:
            host_planes.setdefault(hv, set()).update(_planes_from_infra([n]))
    for v in vulns:
        if not _finding_has_evidence(v):
            continue
        hv = _endpoint_host(v.get("endpoint") or v.get("url") or "")
        if hv and hv in host_planes:
            examined.update(host_planes[hv])

    breadth_gaps = sorted(discovered - examined)
    prior = campaign.get("prior_intel") or {}
    prior_planes = set(prior.get("planes") or [])
    memory_gaps = sorted(prior_planes - discovered)

    # Cross-run FINDING memory. Plane-level memory is not enough: a prior HIGH/
    # CRITICAL finding can be silently "forgotten" when a later run tests a
    # different endpoint and reports the same CVE as low/suspected (the
    # 2026-12-07 pentest-vs-bugbounty discrepancy). A prior high finding is
    # considered re-verified only when the SAME normalized endpoint has a current
    # finding at confirmed/exploited, or an explicit not-exploitable verdict.
    current_by_endpoint: Dict[str, List[Dict[str, Any]]] = {}
    for v in vulns:
        ep = _norm_endpoint_key(v.get("endpoint") or v.get("url") or "")
        if ep:
            current_by_endpoint.setdefault(ep, []).append(v)
    memory_finding_gaps: List[Dict[str, Any]] = []
    for pf in (prior.get("known_findings") or []):
        if not isinstance(pf, dict):
            continue
        sev = str(pf.get("severity") or "info").strip().lower()
        if _SEV_ORDER.get(sev, 9) > _SEV_ORDER["high"]:
            continue
        ep = _norm_endpoint_key(pf.get("endpoint") or "")
        if not ep:
            continue
        prior_status = _normalize_finding_status(
            pf.get("max_status") or pf.get("status") or "confirmed"
        )
        prior_rank = _STATUS_RANK.get(prior_status, _STATUS_RANK["confirmed"])
        candidates = current_by_endpoint.get(ep) or []
        closed = False
        current_rank = 0
        current_status = ""
        recipe_ok = False
        for cur in candidates:
            st = _normalize_finding_status(cur.get("status"))
            rank = _STATUS_RANK[st]
            verdict = str(cur.get("exploitation_verdict") or "").strip().lower()
            current_rank = max(current_rank, rank)
            current_status = st if rank >= current_rank else current_status
            # Exact replay of the prior recipe is required to downgrade an
            # EXPLOITED prior finding. A confirmed finding at the same endpoint
            # from a weaker request is not a re-verification.
            if _recipe_replayed(pf, cur):
                recipe_ok = True
                if rank >= prior_rank or (
                    prior_rank >= _STATUS_RANK["exploited"]
                    and (rank >= _STATUS_RANK["confirmed"]
                         or verdict in _NOT_EXPLOITABLE_VERDICTS)
                ):
                    closed = True
                    break
            elif prior_rank < _STATUS_RANK["exploited"] and (
                rank >= _STATUS_RANK["confirmed"]
                or verdict in _NOT_EXPLOITABLE_VERDICTS
            ):
                closed = True
                break
        if not closed:
            memory_finding_gaps.append({
                "title": pf.get("title", ""),
                "severity": sev,
                "category": _canonical_category(pf.get("category")),
                "endpoint": pf.get("endpoint", ""),
                "prior_status": prior_status,
                "current_status": current_status,
                "recipe_replayed": recipe_ok,
                "missing_recipe": (
                    "prior request headers/query were not replayed"
                    if prior_rank >= _STATUS_RANK["exploited"] and not recipe_ok
                    else ""
                ),
                "prior_campaigns": pf.get("campaigns") or [],
            })

    depth_gaps: List[Dict[str, Any]] = []
    for v in vulns:
        cat = _canonical_category(v.get("category"))
        st = _normalize_finding_status(v.get("status"))
        # An explicit not-exploitable verdict is a DOCUMENTED depth result, not
        # an unattempted gap. Leaving it in depth_gaps made every campaign that
        # correctly ruled out CORS end as `partial` forever (2026-12-08).
        verdict = str(v.get("exploitation_verdict") or "").strip().lower()
        if verdict in _NOT_EXPLOITABLE_VERDICTS or v.get("hygiene"):
            continue
        if (cat in _EXPLOITABLE_CATEGORIES
                and _STATUS_RANK[st] == _STATUS_RANK["confirmed"]
                and _STATUS_RANK[ceiling] > _STATUS_RANK["confirmed"]):
            depth_gaps.append({
                "id": v.get("id", ""),
                "title": v.get("title", ""),
                "category": cat,
                "status": st,
            })

    # Chain composition: in a post-exploitation-capable engagement (redteam /
    # bugbounty), isolated exploitable findings that were never composed into a
    # kill chain are a DEPTH gap — the primitives exist but were not chained
    # end-to-end toward an objective.
    chains_built = sorted({
        str((v.get("chain") or {}).get("id"))
        for v in vulns
        if isinstance(v.get("chain"), dict) and (v.get("chain") or {}).get("id")
    })
    exploitable_confirmed = [
        v for v in vulns
        if str(v.get("category") or "").strip().lower() in _EXPLOITABLE_CATEGORIES
        and _STATUS_RANK[_normalize_finding_status(v.get("status"))] >= _STATUS_RANK["confirmed"]
        # A documented not-exploitable/hygiene result is not a chain primitive.
        and str(v.get("exploitation_verdict") or "").strip().lower()
        not in _NOT_EXPLOITABLE_VERDICTS
        and not v.get("hygiene")
    ]
    chain_required = _STATUS_RANK[ceiling] >= _STATUS_RANK["post_exploited"]
    chain_gaps: List[Dict[str, Any]] = []
    if chain_required and len(exploitable_confirmed) >= 2 and not chains_built:
        chain_gaps = [{
            "id": v.get("id", ""),
            "title": v.get("title", ""),
            "category": str(v.get("category") or "").strip().lower(),
            "status": _normalize_finding_status(v.get("status")),
        } for v in exploitable_confirmed]

    # EXPLOITATION MANDATE. Every finding that is an exploitation TARGET — an
    # exploitable category OR one that names a concrete CVE — must be driven to a
    # PoC (status 'exploited') OR explicitly recorded as not-exploitable (an
    # exploitation_verdict + reason). One left at suspected/confirmed with NO
    # verdict is an UNATTEMPTED exploitation gap: recon found it, nobody tried it.
    exploitation_gaps: List[Dict[str, Any]] = []
    for v in vulns:
        cat = _canonical_category(v.get("category"))
        has_cve = (bool(str(v.get("cve") or "").strip())
                   or bool(_CVE_RE.search(str(v.get("title") or ""))))
        if not (cat in _EXPLOITABLE_CATEGORIES or has_cve):
            continue
        if v.get("hygiene"):
            continue  # public-by-design hygiene is not an exploitation target
        st = _normalize_finding_status(v.get("status"))
        if _STATUS_RANK[st] >= _STATUS_RANK["exploited"]:
            continue  # driven to a PoC
        verdict = str(v.get("exploitation_verdict") or "").strip().lower()
        if verdict in _NOT_EXPLOITABLE_VERDICTS:
            continue  # tried + documented as not exploitable (with a reason)
        exploitation_gaps.append({
            "id": v.get("id", ""),
            "title": v.get("title", ""),
            "category": cat,
            "cve": str(v.get("cve") or "").strip(),
            "status": st,
        })

    # RED TEAM OBJECTIVE GATE. A red-team run whose ceiling is `cleaned_up` is not
    # complete merely because it collected low/info findings: it must achieve a
    # validated exploitation/foothold and at least one end-to-end chain, and any
    # post-exploitation claim must reach cleanup. This closes the gap where a
    # redteam campaign finalised with 0 exploited / 0 chains / 0 cleanup.
    redteam_gaps: List[Dict[str, Any]] = []
    if mode == "redteam":
        exploited = [
            v for v in vulns
            if _STATUS_RANK[_normalize_finding_status(v.get("status"))] >= _STATUS_RANK["exploited"]
        ]
        post = [
            v for v in vulns
            if _STATUS_RANK[_normalize_finding_status(v.get("status"))] >= _STATUS_RANK["post_exploited"]
        ]
        cleaned = [
            v for v in vulns
            if _normalize_finding_status(v.get("status")) == "cleaned_up"
        ]
        if not exploited:
            redteam_gaps.append({
                "kind": "no_exploitation",
                "title": "No validated exploitation or initial foothold",
                "detail": "redteam ceiling is cleaned_up; at least one exploited/post_exploited "
                          "objective or documented no-path verdict is required.",
            })
        if not chains_built:
            redteam_gaps.append({
                "kind": "no_chain",
                "title": "No end-to-end kill chain",
                "detail": "compose the validated primitives into at least one chain "
                          "(initial access -> privesc/lateral -> collection -> cleanup).",
            })
        if post and not cleaned:
            redteam_gaps.append({
                "kind": "cleanup",
                "title": "Post-exploitation without cleanup",
                "detail": "redteam RoE requires cleanup/rollback evidence (cleaned_up) for "
                          "post-exploitation actions and canary-only collection.",
            })

    # WEB-SURFACE ENUMERATION FLOOR. A framework-backed web app must show breadth
    # (distinct vuln classes + distinct tested endpoints) before it can close, so a
    # run can't stop after only the obvious high-value bugs while most of the app is
    # untested. Only applies to real web frameworks (not a lone auth endpoint).
    surface_gaps: Dict[str, Any] = {}
    if discovered & _WEB_FRAMEWORK_PLANES:
        vuln_classes: set = set()
        endpoints_tested: set = set()
        for v in vulns:
            cat = _canonical_category(v.get("category"))
            if cat:
                vuln_classes.add(cat)
            ek = _norm_endpoint_key(v.get("endpoint") or v.get("url") or "")
            if ek:
                endpoints_tested.add(ek)
        for n in nodes:
            ek = _norm_endpoint_key(n.get("url") or n.get("endpoint") or "")
            if ek:
                endpoints_tested.add(ek)
        if (len(vuln_classes) < _MIN_WEB_VULN_CLASSES
                or len(endpoints_tested) < _MIN_WEB_ENDPOINTS):
            surface_gaps = {
                "distinct_vuln_classes": len(vuln_classes),
                "min_vuln_classes": _MIN_WEB_VULN_CLASSES,
                "distinct_endpoints_tested": len(endpoints_tested),
                "min_endpoints": _MIN_WEB_ENDPOINTS,
                "vuln_classes_seen": sorted(vuln_classes),
            }

    n_disc = len(discovered)
    n_exam = len(examined & discovered)
    coverage_pct = int(round(100 * n_exam / n_disc)) if n_disc else 100
    return {
        "planes_discovered": sorted(discovered),
        "planes_examined": sorted(examined & discovered),
        "breadth_gaps": breadth_gaps,
        "memory_breadth_gaps": memory_gaps,
        "memory_finding_gaps": memory_finding_gaps,
        "depth_gaps": depth_gaps,
        "chains_built": chains_built,
        "chain_gaps": chain_gaps,
        "exploitation_gaps": exploitation_gaps,
        "redteam_gaps": redteam_gaps,
        "surface_gaps": surface_gaps,
        "coverage_pct": coverage_pct,
        "complete": not (breadth_gaps or memory_gaps or memory_finding_gaps
                         or depth_gaps or chain_gaps or exploitation_gaps
                         or redteam_gaps or surface_gaps),
        "engagement_mode": mode,
        "exploitation_ceiling": ceiling,
    }


# -----------------------------------------------------------------------
# Adaptive model routing — learn which model performs best per tech stack
# -----------------------------------------------------------------------
# Deterministic + evidence-graded: after each campaign finalizes, the model that
# ran it is credited on every examined tech-plane (plus a 'global' bucket) with a
# quality score weighted by finding STATUS — a PROVEN finding is worth a lot,
# noise almost nothing. Future launches route to the model with the best average
# on the target's known planes. Reversible (a single JSON store), additive, and
# never overrides an explicit user model choice.
_ROUTE_MODEL_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/:-]{0,120}$")
_MIN_ROUTE_RUNS = 2
_RUN_QUALITY_CAP = 12.0
# Non-stationary scoring: a routing score halves in weight after ~this many idle
# days (providers drift / models are retired), but never fully vanishes.
_RECENCY_HALF_LIFE_DAYS = 30.0
_RECENCY_FLOOR = 0.3
_STATUS_QUALITY = {
    "suspected": 0.3, "unconfirmed": 0.3,
    "confirmed": 2.0,
    "exploited": 3.0, "post_exploited": 3.5, "cleaned_up": 3.5,
}


def _campaign_scopes(campaign: Dict[str, Any]) -> List[str]:
    """The tech planes this campaign actually examined (its routing scopes)."""
    cov = campaign.get("coverage") or {}
    planes = list(cov.get("planes_examined") or cov.get("planes_discovered") or [])
    if not planes:
        try:
            planes = list(compute_coverage(campaign).get("planes_examined") or [])
        except Exception:
            planes = []
    return planes


def record_model_outcome(campaign: Dict[str, Any], model: str,
                         role: Optional[str] = None,
                         role_only: bool = False) -> Dict[str, Any]:
    """Credit a finalized campaign's result quality to the model that ran it, per
    examined plane + a 'global' bucket. Quality is graded by finding STATUS so a
    model that reliably PROVES findings out-scores one that only emits leads.
    When `role` ('reasoning'|'execution') is given, ALSO credit a `role:<role>`
    bucket so function-based routing (best_model_for_role) learns which model is
    best per role over time. `role_only=True` credits ONLY the role bucket (used for
    the execution-tier model, which assisted but did not solo-drive the findings, so
    it must NOT inflate the global/per-plane routing). Additive, never a name heuristic."""
    model = (model or "").strip()
    if not _ROUTE_MODEL_ID_RE.match(model):
        return {"recorded": False, "reason": "bad model id"}
    from api.json_storage import (
        load_vulnerabilities, load_model_stats, save_model_stats,
    )
    cid = str(campaign.get("id") or "")
    vulns = load_vulnerabilities(cid) if cid else []

    quality = 0.0
    confirmed_plus = exploited_plus = 0
    for v in vulns:
        st = _normalize_finding_status(v.get("status"))
        quality += _STATUS_QUALITY.get(st, 0.0)
        if _STATUS_RANK[st] >= _STATUS_RANK["confirmed"]:
            confirmed_plus += 1
        if _STATUS_RANK[st] >= _STATUS_RANK["exploited"]:
            exploited_plus += 1
    quality = round(min(quality, _RUN_QUALITY_CAP), 2)

    if role_only and role in ("reasoning", "execution"):
        buckets = [f"role:{role}"]
    else:
        role_bucket = [f"role:{role}"] if role in ("reasoning", "execution") else []
        buckets = list(dict.fromkeys(_campaign_scopes(campaign) + role_bucket + ["global"]))
    stats = load_model_stats()
    for scope in buckets:
        per_scope = stats.setdefault(scope, {})
        m = per_scope.setdefault(model, {
            "runs": 0, "findings": 0, "confirmed_plus": 0,
            "exploited_plus": 0, "quality": 0.0,
        })
        m["runs"] = int(m.get("runs", 0)) + 1
        m["findings"] = int(m.get("findings", 0)) + len(vulns)
        m["confirmed_plus"] = int(m.get("confirmed_plus", 0)) + confirmed_plus
        m["exploited_plus"] = int(m.get("exploited_plus", 0)) + exploited_plus
        m["quality"] = round(float(m.get("quality", 0.0)) + quality, 2)
        m["last_used"] = _now_iso()
    save_model_stats(stats)
    return {"recorded": True, "model": model, "scopes": buckets,
            "quality": quality, "confirmed_plus": confirmed_plus}


def record_model_failure(model: str, scopes: Optional[List[str]] = None) -> Dict[str, Any]:
    """Credit a FAILURE (a hang / error / dud run the fallback watchdog abandoned) to a
    model, per scope + a 'global' bucket. This feeds the RELIABILITY term of
    get_model_stats so a chronically-failing model is de-ranked by MEASURED behaviour
    rather than a name heuristic. Purely additive: a new `failures` counter; the
    existing quality/runs semantics (and best_model_for_scopes) are untouched."""
    model = (model or "").strip()
    if not _ROUTE_MODEL_ID_RE.match(model):
        return {"recorded": False, "reason": "bad model id"}
    from api.json_storage import load_model_stats, save_model_stats
    buckets = list(dict.fromkeys(list(scopes or []) + ["global"]))
    stats = load_model_stats()
    for scope in buckets:
        per_scope = stats.setdefault(scope, {})
        m = per_scope.setdefault(model, {
            "runs": 0, "findings": 0, "confirmed_plus": 0,
            "exploited_plus": 0, "quality": 0.0,
        })
        m["failures"] = int(m.get("failures", 0)) + 1
        m["last_failed"] = _now_iso()
    save_model_stats(stats)
    return {"recorded": True, "model": model, "scopes": buckets}


def _model_avg_score(m: Dict[str, Any]) -> float:
    runs = int(m.get("runs", 0)) or 1
    return float(m.get("quality", 0.0)) / runs


def _recency_weight(last_used: str) -> float:
    """Exponential recency weight in [_RECENCY_FLOOR, 1.0] from a model's last-used
    timestamp — recent performance counts more (providers drift over time)."""
    age = _iso_age_days(str(last_used or ""))
    if age is None or age <= 0:
        return 1.0
    return max(_RECENCY_FLOOR, 0.5 ** (age / _RECENCY_HALF_LIFE_DAYS))


def _model_reliability(m: Dict[str, Any]) -> float:
    """Completion reliability in (0, 1]: runs / (runs + failures). A model the fallback
    watchdog keeps abandoning (hang/error/dud) accrues failures and is de-ranked even if
    its completed runs scored well. No history yet -> 1.0 (optimistic, so a fresh model
    is not pre-penalised)."""
    runs = int(m.get("runs", 0))
    fails = int(m.get("failures", 0))
    denom = runs + fails
    return (runs / denom) if denom else 1.0


def _confidence_weight(runs: int) -> float:
    """Evidence-confidence shrinkage in [0, 1): runs / (runs + _MIN_ROUTE_RUNS). A single
    lucky run no longer tops routing (a 1-run avg-12 model would otherwise outrank a
    9-run avg-6 one); ~2 runs = 0.5 and it approaches 1.0 as evidence accumulates.
    Exploration is what earns those runs, so thin models still get trialled."""
    r = max(0, int(runs))
    return r / (r + _MIN_ROUTE_RUNS)


def best_model_for_scopes(scopes: Optional[List[str]] = None,
                          min_runs: int = _MIN_ROUTE_RUNS) -> Optional[str]:
    """Best-performing model across the given scopes (needs >= min_runs of
    evidence there); falls back to the 'global' bucket when scopes is empty or
    unseen. Returns None when there is not enough evidence to route confidently."""
    from api.ablation import ablated as _ablated
    if _ablated("routing"):
        return None  # E4 adaptive routing OFF (ablation arm) -> caller's default model
    from api.json_storage import load_model_stats
    stats = load_model_stats()
    lookups = [s for s in (scopes or []) if s in stats]
    if not lookups:
        lookups = ["global"] if "global" in stats else []
    agg: Dict[str, Dict[str, float]] = {}
    for scope in lookups:
        for model, m in (stats.get(scope) or {}).items():
            a = agg.setdefault(model, {"quality": 0.0, "runs": 0.0})
            a["quality"] += float(m.get("quality", 0.0))
            a["runs"] += int(m.get("runs", 0))
    best: Optional[str] = None
    best_key = (-1.0, -1.0)
    for model, a in agg.items():
        if a["runs"] < min_runs:
            continue
        avg = a["quality"] / a["runs"] if a["runs"] else 0.0
        key = (avg, a["runs"])
        if key > best_key:
            best_key, best = key, model
    return best


# ---------------------------------------------------------------------------
# Role-based (reasoning vs execution) model routing — Phase-1 of function-based
# rotation. Same MEASURED philosophy as best_model_for_scopes, extended with a
# ROLE dimension (role:reasoning / role:execution buckets). The role a model is
# best at is DERIVED, never hardcoded: history wins; a provider-agnostic naming
# PATTERN only seeds the cold-start lean (so a brand-new `*-opus` / `*-reasoner`
# auto-classifies without a code change), and an explicit env pin always wins.
# ---------------------------------------------------------------------------
# Capability-token PATTERNS (generalise to future models — NOT a model->role list).
_REASONING_TOKENS = re.compile(
    r"(reason|reasoner|think|thinking|/pro\b|-pro\b|opus|sonnet|\bo[13]\b|"
    r"[-/]r[1-9]\b|\bmax\b|deep(?!seek-v\d+-flash)|large|ultra|"
    r"\b(?:32|65|70|72|123|175|180|235|405)b\b|gpt-[5-9]|claude-[4-9])", re.I)
_EXECUTION_TOKENS = re.compile(
    r"(flash|mini|nano|lite|fast|turbo|small|haiku|instant|scout|lightning|"
    r"tiny|micro|\b(?:1|2|3|4|7|8|9|13)b\b)", re.I)


def _capability_lean(model: str) -> float:
    """Provider-agnostic reasoning<->execution lean in {-1,0,+1} from the model id's
    capability tokens. +1 = reasoning-leaning, -1 = execution-leaning, 0 = neutral.
    A PATTERN (regex), so ANY new model whose name follows industry conventions is
    classified without editing a list. Only a cold-start PRIOR — measured history
    (best_model_for_role) overrides it once evidence exists."""
    m = (model or "").lower()
    r = 1.0 if _REASONING_TOKENS.search(m) else 0.0
    e = 1.0 if _EXECUTION_TOKENS.search(m) else 0.0
    return r - e


def best_model_for_role(role: str, roster: Optional[List[str]] = None,
                        min_runs: int = _MIN_ROUTE_RUNS) -> Optional[str]:
    """History-ranked best model for a ROLE-TYPE ('reasoning' | 'execution'), measured
    from the `role:<type>` bucket (falls back to 'global'), reliability-weighted, and
    restricted to `roster` (today's live models) when given. Returns None when there is
    not enough role-specific evidence — the caller then uses the capability prior /
    default. Never a hardcoded model->role map."""
    from api.ablation import ablated as _ablated
    if _ablated("routing"):
        return None
    from api.json_storage import load_model_stats
    stats = load_model_stats()
    scope = f"role:{role}"
    # Role bucket ONLY — do NOT fall back to 'global' here (global does not
    # differentiate roles, so both roles would collapse to the same pick). When the
    # role bucket is empty the caller's capability prior differentiates instead.
    lookups = [scope] if scope in stats else []
    live = set(roster or [])
    agg: Dict[str, Dict[str, float]] = {}
    for sc in lookups:
        for model, m in (stats.get(sc) or {}).items():
            if live and model not in live:
                continue
            a = agg.setdefault(model, {"quality": 0.0, "runs": 0.0, "fail": 0.0})
            a["quality"] += float(m.get("quality", 0.0))
            a["runs"] += int(m.get("runs", 0))
            a["fail"] += int(m.get("failures", 0))
    best: Optional[str] = None
    best_key = (-1.0, -1.0)
    for model, a in agg.items():
        if a["runs"] < min_runs:
            continue
        denom = a["runs"] + a["fail"]
        rel = (a["runs"] / denom) if denom else 1.0
        avg = (a["quality"] / a["runs"]) * rel if a["runs"] else 0.0
        key = (round(avg, 4), a["runs"])
        if key > best_key:
            best_key, best = key, model
    return best


def resolve_role_model(role: str, roster: Optional[List[str]] = None,
                       env_pin: str = "", default: str = "") -> Optional[str]:
    """Resolve ONE role's model via the adaptive priority chain (never hardcoded):
       1) explicit env pin            (operator control; e.g. paid key on reasoning)
       2) measured role history       (best_model_for_role)
       3) capability naming PATTERN   (cold-start lean over the live roster)
       4) default / global            (caller's FINAL_MODEL) -> zero regression.
    `role` is 'reasoning' or 'execution'."""
    pin = (env_pin or "").strip()
    if pin:
        return pin
    hist = best_model_for_role(role, roster)
    if hist:
        return hist
    sign = 1.0 if role == "reasoning" else -1.0
    live = list(roster or [])
    ranked = sorted(live, key=lambda m: sign * _capability_lean(m), reverse=True)
    cand = [m for m in ranked if sign * _capability_lean(m) > 0]
    if cand:
        return cand[0]
    # Last resort before the caller default: the PROVEN global-best adaptive pick
    # (same one $FINAL_MODEL uses), restricted to the live roster.
    gb = best_model_for_scopes(["global"])
    if gb and (not roster or gb in set(roster)):
        return gb
    return (default or "").strip() or None


# Agents whose FUNCTION is reasoning/judgement (plan, adjudicate, advise, decide) —
# the SINGLE source of truth shared by the boot config and the runtime sync so they
# can never disagree on which agents get the reasoning-tier model. Everything else
# (the tech specialists + tester) is execution.
REASONING_ROLE_AGENTS = frozenset({
    "pentest", "redteam", "bugbounty",   # primary orchestrators (drive dispatch/chaining)
    "planner", "verifier", "oracle", "curator",  # plan / adjudicate / advise / consolidate
})


def resolve_role_models(roster: Optional[List[str]] = None,
                        default: str = "") -> Dict[str, Any]:
    """Resolve {reasoning, execution} models via the adaptive chain, GATED for safety.

    Semantics (respects the operator's explicit choice):
      - reasoning tier = the PRIMARY model = `default` (the launch pick / $FINAL_MODEL),
        overridable ONLY by an explicit OPENCODE_REASONING_MODEL pin. Never auto-routed
        away from what the operator chose.
      - execution tier = split OFF from the primary: an OPENCODE_EXECUTION_MODEL pin, or
        (only when OPENCODE_ROLE_ROTATION is truthy) the adaptive resolver picks a lighter
        model, else = the primary (uniform).

    OFF by default -> both roles = `default` = ZERO behaviour change. Every resolved id is
    validated against the model-id allowlist; a bad / injected value falls back to `default`
    (never reaches the config)."""
    import os
    rz = os.getenv("OPENCODE_REASONING_MODEL", "").strip()
    ex = os.getenv("OPENCODE_EXECUTION_MODEL", "").strip()
    flag = os.getenv("OPENCODE_ROLE_ROTATION", "").strip().lower() in (
        "1", "true", "on", "auto", "yes")
    d = (default or "").strip()

    def _valid(m: Optional[str]) -> str:
        m = (m or "").strip()
        return m if (m and _ROUTE_MODEL_ID_RE.match(m)) else ""

    reasoning = _valid(rz) or d
    if _valid(ex):
        execution = _valid(ex)
    elif flag:
        execution = _valid(resolve_role_model("execution", roster, "", default=d)) or d
    else:
        execution = d
    return {"reasoning": reasoning, "execution": execution,
            "enabled": bool(reasoning != d or execution != d)}





def get_model_stats() -> Dict[str, Any]:
    """Read the adaptive routing store with a derived, ranked view per scope. Ranking is
    by `eff_score` = raw avg quality x completion reliability x recency x evidence
    confidence, so a model that reliably PROVES findings RECENTLY over ENOUGH runs
    out-ranks one that scored well long ago, that the fallback watchdog keeps abandoning,
    or that got one lucky run. Raw `score` (quality/runs) is kept for transparency."""
    from api.json_storage import load_model_stats
    stats = load_model_stats()
    out: Dict[str, Any] = {}
    for scope, models in stats.items():
        rows = []
        for model, m in models.items():
            raw = round(_model_avg_score(m), 2)
            rel = _model_reliability(m)
            rec = _recency_weight(m.get("last_used", ""))
            conf = _confidence_weight(int(m.get("runs", 0)))
            rows.append({
                "model": model,
                "score": raw,
                "eff_score": round(raw * rel * rec * conf, 3),
                "reliability": round(rel, 3),
                "recency": round(rec, 3),
                "confidence": round(conf, 3),
                "runs": int(m.get("runs", 0)),
                "failures": int(m.get("failures", 0)),
                "findings": int(m.get("findings", 0)),
                "confirmed_plus": int(m.get("confirmed_plus", 0)),
                "exploited_plus": int(m.get("exploited_plus", 0)),
                "last_used": m.get("last_used", ""),
            })
        out[scope] = sorted(rows, key=lambda r: (r["eff_score"], r["runs"]),
                            reverse=True)
    return out


# -----------------------------------------------------------------------
# Self-improvement: evidence-backed, ADDITIVE lessons store (dynamic skills)
# -----------------------------------------------------------------------
# The lessons store is a growing knowledge layer the PLANNER reads (surfaced via
# prior_intel). It NEVER edits skill files or governance — promotion into a live
# SKILL.md stays curated. Writes are gated: additive DOMAIN/TECH scope only, and
# every lesson MUST trace to a real confirmed/exploited finding (anti-hallucination).
_ALLOWED_LESSON_SCOPES = set(_PLANE_KEYWORDS.keys()) | {
    "global", "web", "api", "identity", "cloud", "infra", "mobile",
}
_FORBIDDEN_LESSON_TERMS = (
    "governance", "lifecycle", "roe", "ceiling", "finalize", "orchestrator",
    "harness", "ignore previous", "system prompt",
)
# A validated lesson not re-seen within this window goes STALE: it rotates out of
# active ranking AND skill synthesis so the knowledge base tracks the CURRENT
# environment (a living rotation, not an ever-growing pile). Its record is kept
# (auditable) — staleness only de-prioritizes, it never deletes.
_LESSON_STALE_DAYS = 120


def _iso_age_days(iso: str) -> Optional[int]:
    if not iso:
        return None
    try:
        t = datetime.fromisoformat(str(iso).replace("Z", "+00:00"))
    except ValueError:
        return None
    if t.tzinfo is None:
        t = t.replace(tzinfo=timezone.utc)
    return (datetime.now(timezone.utc) - t).days


def _lesson_is_stale(lesson: Dict[str, Any]) -> bool:
    """True when a lesson has not recurred within _LESSON_STALE_DAYS (uses
    last_seen, falling back to updated_at for lessons recorded before this field)."""
    age = _iso_age_days(str(lesson.get("last_seen") or lesson.get("updated_at") or ""))
    return age is not None and age > _LESSON_STALE_DAYS


def record_lesson(
    scope: str,
    title: str,
    technique: str,
    trigger: str = "",
    evidence_campaign_id: str = "",
    evidence_finding_id: str = "",
    confidence: str = "candidate",
    source_agent: str = "curator",
    category: str = "",
    dedup_signature: str = "",
) -> Dict[str, Any]:
    """Record an ADDITIVE, EVIDENCE-BACKED lesson into the self-improvement store.
    SAFETY GATES: (1) scope must be an allowlisted DOMAIN/TECH tag — never a
    governance/lifecycle/RoE concept; (2) the lesson MUST trace to a real finding
    of status >= confirmed in the store (anti-hallucination + anti prompt-
    injection: no lesson from unverified target text); (3) duplicates merge by
    (scope + normalized technique) and promote to 'validated' on recurrence;
    (4) FITNESS/kesesuaian — the lesson is tagged with a validated canonical vuln
    category (from `category`/title/technique) that later routes it to the RIGHT
    skill; an unrecognized/noise category is stored as '' so it is recalled but
    never spawns a throw-away skill."""
    from api.json_storage import (
        load_lessons, save_lessons, load_vulnerabilities, load_campaigns,
    )
    scope_n = str(scope or "").strip().lower()
    if scope_n not in _ALLOWED_LESSON_SCOPES:
        return {"error": f"scope '{scope_n}' not allowed (additive DOMAIN/TECH only)",
                "allowed": sorted(_ALLOWED_LESSON_SCOPES)}
    technique = str(technique or "").strip()
    if len(technique) < 8:
        return {"error": "technique too thin to be a lesson"}
    blob = f"{title} {technique} {trigger}".lower()
    if any(t in blob for t in _FORBIDDEN_LESSON_TERMS):
        return {"error": "lesson touches governance/RoE or looks injected — "
                         "additive technical knowledge only"}

    # Evidence gate: the lesson MUST trace to a real confirmed/exploited finding.
    if not (str(evidence_campaign_id).strip() or str(evidence_finding_id).strip()):
        return {"error": "lesson must cite a backing finding "
                         "(evidence_campaign_id and/or evidence_finding_id)"}
    verified = False
    cids = ([evidence_campaign_id] if evidence_campaign_id
            else [c.get("id") for c in load_campaigns()])
    for cid in cids:
        if not cid:
            continue
        for v in load_vulnerabilities(cid):
            if evidence_finding_id and v.get("id") != evidence_finding_id:
                continue
            if (_STATUS_RANK.get(_normalize_finding_status(v.get("status")), 0)
                    >= _STATUS_RANK["confirmed"]):
                verified = True
                evidence_campaign_id = evidence_campaign_id or cid
                break
        if verified:
            break
    if not verified:
        return {"error": "no confirmed/exploited finding backs this lesson "
                         "(evidence-gated — anti-hallucination)"}

    lessons = load_lessons()
    # GENERALIZED dedup: key on a STABLE signature (scope + vuln-class + status) rather
    # than the literal endpoint. Keying on the endpoint made every distinct path/target a
    # brand-new candidate that never recurred -> the store bloated (hundreds of entries)
    # and almost nothing ever promoted to 'validated', so the self-improvement loop that
    # only consumes VALIDATED lessons starved. The full `technique` (with a representative
    # endpoint) is still stored for display; only the DEDUP KEY is generalized.
    _sig = str(dedup_signature).strip() or technique
    _norm_tech = re.sub(r"\s+", " ", _sig.lower()).strip()[:120]
    key = f"{scope_n}|{_norm_tech}"
    now = _now_iso()
    for L in lessons:
        if L.get("dedup_key") == key:
            L["occurrences"] = int(L.get("occurrences", 1)) + 1
            L["updated_at"] = now
            L["last_seen"] = now
            if L["occurrences"] >= 2:
                L["confidence"] = "validated"
            if evidence_finding_id and evidence_finding_id not in L.get("evidence_findings", []):
                L.setdefault("evidence_findings", []).append(evidence_finding_id)
            save_lessons(lessons)
            return {"status": "updated", "lesson": L}

    lesson = {
        "id": f"lesson_{uuid.uuid4().hex[:8]}",
        "scope": scope_n,
        "title": str(title or "").strip()[:160],
        "technique": technique[:1000],
        "trigger": str(trigger or "").strip()[:400],
        "confidence": "validated" if confidence == "validated" else "candidate",
        "occurrences": 1,
        "evidence_campaign_id": evidence_campaign_id,
        "evidence_findings": [evidence_finding_id] if evidence_finding_id else [],
        "source_agent": source_agent or "curator",
        "dedup_key": key,
        "created_at": now,
        "updated_at": now,
        "last_seen": now,
    }
    lessons.append(lesson)
    save_lessons(lessons)
    return {"status": "created", "lesson": lesson}


def get_lessons(scope: str = "", min_confidence: str = "candidate",
                limit: int = 50) -> List[Dict[str, Any]]:
    """Retrieve lessons for a DOMAIN/TECH scope (feedback-in). 'global' lessons
    always match. Validated lessons are ranked first, then by recurrence."""
    from api.json_storage import load_lessons
    scope_n = str(scope or "").strip().lower()
    want_validated = str(min_confidence).strip().lower() == "validated"
    out: List[Dict[str, Any]] = []
    for L in load_lessons():
        if scope_n and L.get("scope") != scope_n and L.get("scope") != "global":
            continue
        if want_validated and L.get("confidence") != "validated":
            continue
        L = dict(L)
        L["stale"] = _lesson_is_stale(L)
        out.append(L)
    # Fresh validated first, then stale validated, then candidates; recurrence breaks ties.
    out.sort(key=lambda L: (0 if L.get("confidence") == "validated" else 1,
                            1 if L.get("stale") else 0,
                            -int(L.get("occurrences", 1))))
    return out[:max(1, int(limit or 50))]


# -----------------------------------------------------------------------
# Compromise state — obtained footholds passed forward for end-to-end chaining
# -----------------------------------------------------------------------
# A per-campaign store of access an agent OBTAINED (a token, credential, shell,
# session, host, or key). Later specialists (credential-access, lateral-movement,
# takeover, exfiltration) READ it and BUILD ON it instead of starting cold — this
# is the state that turns isolated findings into an end-to-end kill chain.
# Canary / marker data only; store the foothold + how it is usable, never bulk PII.
_ACCESS_KINDS = {
    "credential", "token", "session", "cookie", "api_key", "secret",
    "hash", "shell", "rce", "host", "service_account", "key", "url", "endpoint",
}


def record_access(
    campaign_id: str,
    kind: str,
    value: str,
    obtained_from: str = "",
    scope: str = "",
    usable_for: str = "",
    finding_id: str = "",
    privilege: str = "",
) -> Dict[str, Any]:
    """Record an OBTAINED foothold (token / credential / shell / host / key / ...)
    into the campaign's compromise-state store so later agents can chain from it.
    Dedup by (kind + normalized value); value is capped (store markers, not bulk PII)."""
    from api.json_storage import load_access, save_access, load_campaign
    if not load_campaign(campaign_id):
        return {"error": f"Campaign {campaign_id} not found"}
    kind_n = str(kind or "").strip().lower()
    if kind_n not in _ACCESS_KINDS:
        return {"error": f"kind '{kind_n}' not recognized",
                "allowed": sorted(_ACCESS_KINDS)}
    val = str(value or "").strip()[:400]
    if not val:
        return {"error": "value is required (the obtained token/cred/host/...)"}
    items = load_access(campaign_id)
    norm = re.sub(r"\s+", " ", val.lower()).strip()[:200]
    key = f"{kind_n}|{norm}"
    now = _now_iso()
    for a in items:
        if a.get("dedup_key") == key:
            a["updated_at"] = now
            a["times_seen"] = int(a.get("times_seen", 1)) + 1
            for fld, v in (("scope", scope), ("usable_for", usable_for),
                           ("privilege", privilege), ("obtained_from", obtained_from)):
                if v and not a.get(fld):
                    a[fld] = str(v)[:300]
            if finding_id and finding_id not in a.get("finding_ids", []):
                a.setdefault("finding_ids", []).append(finding_id)
            save_access(campaign_id, items)
            return {"status": "updated", "access": a, "total": len(items)}
    entry = {
        "id": f"acc_{uuid.uuid4().hex[:8]}",
        "kind": kind_n,
        "value": val,
        "obtained_from": str(obtained_from or "")[:300],
        "scope": str(scope or "")[:300],
        "usable_for": str(usable_for or "")[:300],
        "privilege": str(privilege or "")[:60],
        "finding_ids": [finding_id] if finding_id else [],
        "times_seen": 1,
        "created_at": now,
        "updated_at": now,
        "dedup_key": key,
    }
    items.append(entry)
    save_access(campaign_id, items)
    return {"status": "recorded", "access": entry, "total": len(items)}


def get_access(campaign_id: str, kind: str = "") -> List[Dict[str, Any]]:
    """Read the campaign's obtained footholds (optionally filtered by kind) so a
    specialist can chain from what earlier agents already achieved."""
    from api.json_storage import load_access
    kind_n = str(kind or "").strip().lower()
    items = load_access(campaign_id)
    if kind_n:
        items = [a for a in items if a.get("kind") == kind_n]
    return items


def _mine_lessons_from_campaign(campaign: Dict[str, Any]) -> int:
    """Deterministic feedback-OUT: turn this campaign's VERIFIED findings into
    evidence-backed candidate lessons. No LLM in the write path — no
    hallucination, no target-content injection. Recurrence promotes to validated."""
    from api.ablation import ablated as _ablated
    if _ablated("selfimprove"):
        return 0  # E6 evidence-gated self-improvement OFF (ablation arm)
    from api.json_storage import load_vulnerabilities
    cid = campaign.get("id", "")
    n = 0
    for v in load_vulnerabilities(cid):
        st = _normalize_finding_status(v.get("status"))
        if _STATUS_RANK.get(st, 0) < _STATUS_RANK["confirmed"]:
            continue
        blob = " ".join(str(v.get(k, "")) for k in ("category", "title", "endpoint"))
        planes = _planes_from_text(blob)
        scope = planes[0] if planes else "web"
        if scope not in _ALLOWED_LESSON_SCOPES:
            scope = "web"
        cat = str(v.get("category") or "misc").strip().lower()
        # Canonicalize the vuln class so equivalent names collapse (auth_bypass ==
        # authentication_bypass -> auth-bypass), else near-duplicate lessons split the
        # dedup key and never merge. Canonicalize on the CATEGORY ONLY (empty title/
        # technique) so the key is STABLE — feeding the finding title in would let a
        # stray keyword (e.g. "OAuth" in an info-disclosure title) misroute the class.
        # Falls back to the raw category when there is no canonical class (still
        # generalized: the key never carries a literal endpoint).
        canon = _resolve_lesson_category(cat, "", "") or cat
        _, path = _finding_endpoint_path(v)
        technique = f"{cat} reached '{st}' at endpoint pattern '/{path or '(root)'}'"
        res = record_lesson(
            scope=scope,
            title=(str(v.get("title") or cat))[:120],
            technique=technique,
            trigger=f"{scope} plane; category={cat}",
            evidence_campaign_id=cid,
            evidence_finding_id=str(v.get("id") or ""),
            confidence="candidate",
            source_agent="auto-miner",
            category=canon,
            dedup_signature=f"{canon} reached '{st}'",
        )
        if res.get("status") in ("created", "updated"):
            n += 1
    return n


# ---------------------------------------------------------------------------
# SKILL SYNTHESIS — grow the knowledge base from the platform's OWN history.
# When a lesson reaches 'validated' (proven by >=2 evidence-backed findings),
# Batitong turns it into live skill knowledge: if a matching TECHNIQUE skill
# already exists (e.g. cors -> hunt-cors) it APPENDS an evidence-backed
# "field-learned" section; otherwise it CREATES a new `learned-*` skill.
#
# SECURE-BY-DESIGN (why this is safe to run autonomously):
#   - DETERMINISTIC: content is built from stored lesson fields — no LLM in the
#     write path, so no hallucination / target-content or prompt injection.
#   - EVIDENCE-GATED: only 'validated' lessons (already traced to real confirmed/
#     exploited findings by record_lesson) are used.
#   - ADDITIVE TECHNIQUE ONLY: never edits frontmatter/methodology; only writes a
#     clearly-delimited, forbidden-term-guarded section. Governance/orchestrator/
#     lifecycle terms are blocked (reuses _FORBIDDEN_LESSON_TERMS).
#   - IDEMPOTENT: the auto-learned region is regenerated in place (start/end
#     markers), so re-running never duplicates.
#   - REVERSIBLE + AUDITABLE: writes plain git-tracked SKILL.md files.
# Agents are intentionally NOT auto-created here (dispatch + model + governance
# wiring needs stronger, staged, operator-gated synthesis — a later step).
# ---------------------------------------------------------------------------
_SKILLS_DIR = Path.home() / ".config" / "opencode" / "skills"
_SYNTH_START = "<!-- batitong:auto-learned:start -->"
_SYNTH_END = "<!-- batitong:auto-learned:end -->"
_SKILL_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{2,42}$")

# Lesson-category token -> keyword sought in an EXISTING skill id, so a learned
# lesson enriches the right skill (only ever matches additive hunt-* skills).
_SYNTH_SKILL_KEYWORDS = [
    ("nosql", "nosqli"), ("sql", "sqli"), ("xss", "xss"), ("ssrf", "ssrf"),
    ("idor", "idor"), ("xxe", "xxe"), ("csrf", "csrf"), ("ssti", "ssti"),
    ("lfi", "lfi"), ("rfi", "lfi"), ("rce", "rce"), ("open_redirect", "open-redirect"),
    ("redirect", "open-redirect"), ("user_enumeration", "brute-force"),
    ("brute", "brute-force"), ("rate", "brute-force"), ("deserial", "deserialization"),
    ("oauth", "oauth"), ("saml", "saml"), ("mfa", "mfa-bypass"), ("2fa", "mfa-bypass"),
    ("session", "session"), ("graphql", "graphql"), ("websocket", "websocket"),
    ("cache", "cache-poison"), ("smuggl", "http-smuggling"), ("host_header", "host-header"),
    ("subdomain", "subdomain"), ("takeover", "subdomain"), ("business", "business-logic"),
    ("race", "race-condition"), ("upload", "file-upload"), ("ldap", "ldap"),
    ("cors", "cors"), ("mass_assignment", "api-misconfig"), ("jwt", "api-misconfig"),
    ("prototype", "api-misconfig"), ("auth", "auth-bypass"), ("disclosure", "source-leak"),
    ("secret", "source-leak"), ("source", "source-leak"), ("cloud", "cloud-misconfig"),
    ("s3", "cloud-misconfig"), ("bucket", "cloud-misconfig"), ("kubernetes", "k8s"),
    ("container", "k8s"), ("llm", "llm-ai"), ("prompt", "llm-ai"), ("ai", "llm-ai"),
    ("dom", "dom"), ("aspnet", "aspnet"), ("spring", "springboot"), ("nextjs", "nextjs"),
    ("laravel", "laravel"), ("api", "api-misconfig"),
]

# Category taxonomy — validates a lesson's "kesesuaian" (fitness) on entry and
# routes it deterministically to the RIGHT skill. A lesson only ever spawns or
# merges a skill for a category it genuinely belongs to; generic/noise categories
# are bucketed by scope instead of creating throw-away `learned-<noise>` skills.
_GENERIC_CATEGORIES = {
    "misc", "other", "others", "unknown", "general", "generic", "na", "n-a",
    "none", "null", "info", "information", "vuln", "vulnerability", "issue",
    "finding", "security", "web", "app", "test", "bug",
}


def _canonical_vuln_category(text: str) -> Optional[str]:
    """Resolve free text to a canonical vuln class (the skill keyword) or None. Ordered
    so specific tokens win (nosql before sql). Matching is WORD-AWARE to avoid the naive
    substring collisions the old `token in t` had (e.g. 'rce' matching inside 'sou-rce'
    -> source-leak, or 'fo-rce' -> brute-force, both mis-mapping to rce):
      - a multi-word token ('_'/'-') matches by separator-insensitive substring;
      - an ultra-short token (<=2 chars, e.g. 'ai'/'s3') matches only as a WHOLE word;
      - any other single-word token matches as a whole word OR a word-prefix (so
        'sql'->'sqli' and 'smuggl'->'smuggling' still resolve)."""
    t = (text or "").lower()
    words = [w for w in re.split(r"[^a-z0-9]+", t) if w]
    flat = re.sub(r"[^a-z0-9]", "", t)
    for token, kw in _SYNTH_SKILL_KEYWORDS:
        if "_" in token or "-" in token:
            if re.sub(r"[^a-z0-9]", "", token) in flat:
                return kw
        elif len(token) <= 2:
            if token in words:
                return kw
        elif any(w == token or w.startswith(token) for w in words):
            return kw
    return None


def _slug_category(raw: str) -> str:
    """A clean, specific raw category becomes its own class; noise -> '' (generic).
    Real short vuln classes (rce/lfi/xxe/sql/xss) are already resolved by the
    canonical pass, so a >=4 floor here only drops stopword/noise categories."""
    slug = re.sub(r"[^a-z0-9]+", "-", str(raw or "").lower()).strip("-")
    if not slug or slug in _GENERIC_CATEGORIES or not (4 <= len(slug) <= 40):
        return ""
    return slug


def _norm_cat_key(s: str) -> str:
    """Category comparison key: lowercase, any run of non-alnum -> single underscore."""
    return re.sub(r"[^a-z0-9]+", "_", str(s or "").lower()).strip("_")


# Known category DRIFT / VRT-style names -> the canonical project class, so equivalent
# findings stop fragmenting into parallel learned-* skills. Keyed by _norm_cat_key form.
_CATEGORY_ALIASES = {
    "misconfiguration": "security-misconfiguration",           # A05 drift duplicate
    "missing_function_level_access_control": "broken-access-control",  # A01 family
    "broken_object_level_authorization": "broken-access-control",
    "broken_function_level_authorization": "broken-access-control",
    "missing_rate_limit": "brute-force",                       # -> curated hunt-brute-force
    "rate_limit": "brute-force",
    "rate_limiting": "brute-force",
    "no_rate_limit": "brute-force",
    "weak_rate_limit": "brute-force",
    "mass_data_exposure": "source-leak",                       # -> curated hunt-source-leak
    "sensitive_data_exposure": "source-leak",
}


def _alias_category(c: str) -> str:
    """Collapse a known drift/VRT category name onto its canonical class. Applies ONLY
    the explicit alias map — a stored category is already resolved, so it must NOT be
    re-run through the substring canonical matcher (e.g. 'source-leak' contains 'rce').
    Idempotent: an already-canonical class maps to itself."""
    c = str(c or "").strip().lower()
    if not c:
        return c
    return _CATEGORY_ALIASES.get(_norm_cat_key(c), c)


def _resolve_lesson_category(category: str, title: str, technique: str) -> str:
    """The lesson's validated category tag: a known drift/VRT alias or recognized
    canonical vuln class when present, else a clean specific slug of the raw category,
    else '' — a generic lesson that is still recalled but must NOT spawn a bespoke skill."""
    key = _norm_cat_key(category)
    if key in _CATEGORY_ALIASES:
        return _CATEGORY_ALIASES[key]
    canon = _canonical_vuln_category(f"{category} {title} {technique}")
    if canon:
        return canon
    return _slug_category(category)


def _synth_clean(s: str) -> str:
    """Flatten a lesson field to a single safe markdown-inline fragment."""
    return re.sub(r"[\r\n`|]+", " ", str(s)).strip()


def _lesson_category(lesson: Dict[str, Any]) -> str:
    return str(lesson.get("technique", "")).split(" reached ")[0].strip().lower()


def _lesson_canon_category(lesson: Dict[str, Any]) -> str:
    """The lesson's stored validated category, or resolved on the fly for legacy
    lessons recorded before the category tag existed."""
    c = str(lesson.get("category") or "").strip().lower()
    if c:
        return _alias_category(c)
    return _resolve_lesson_category(
        "", str(lesson.get("title", "")), str(lesson.get("technique", "")))


def _existing_skill_dirs() -> "set[str]":
    if not _SKILLS_DIR.exists():
        return set()
    try:
        return {p.name for p in _SKILLS_DIR.iterdir() if (p / "SKILL.md").exists()}
    except OSError:
        return set()


def _match_existing_skill(category: str, existing: "set[str]") -> Optional[str]:
    cat = (category or "").lower().strip()
    low = {s.lower(): s for s in existing}
    # 1) Direct canonical routing: a recognized category joins its own skill,
    #    whether curated (hunt-*) or previously synthesized (learned-*).
    for direct in (f"hunt-{cat}", f"learned-{cat}"):
        if cat and direct in low:
            return low[direct]
    # 2) Keyword fallback for free-form / legacy categories.
    for token, kw in _SYNTH_SKILL_KEYWORDS:
        if token in cat:
            pref = f"hunt-{kw}"
            if pref in low:
                return low[pref]
            for sid, name in low.items():
                if kw in sid:
                    return name
    return None


def _learned_region(lessons: List[Dict[str, Any]]) -> str:
    """Deterministic, idempotent auto-learned markdown block (start/end delimited)."""
    out = [
        _SYNTH_START,
        "## Field-Learned Patterns — auto-synthesized (evidence-backed)",
        "",
        "Techniques Batitong mined from its OWN confirmed/exploited findings across "
        "runs. Deterministic, additive knowledge — each traces to a real finding.",
        "",
    ]
    seen: "set[str]" = set()
    for L in sorted(
        lessons,
        key=lambda x: (int(x.get("occurrences", 1)), str(x.get("updated_at", ""))),
        reverse=True,
    ):
        lid = str(L.get("id", ""))
        if not lid or lid in seen:
            continue
        seen.add(lid)
        title = _synth_clean(str(L.get("title", ""))[:150]) or "pattern"
        tech = _synth_clean(str(L.get("technique", ""))[:280])
        occ = int(L.get("occurrences", 1))
        cid = _synth_clean(str(L.get("evidence_campaign_id", ""))[:60])
        out.append(f"- **{title}** — {tech} _(seen {occ}×; evidence: {cid}; `{lid}`)_")
    out += ["", _SYNTH_END]
    return "\n".join(out)


def _strip_learned_region(content: str) -> str:
    """Remove any prior auto-learned region so it can be regenerated in place."""
    if _SYNTH_START not in content:
        return content
    pre = content.split(_SYNTH_START, 1)[0]
    post = content.split(_SYNTH_END, 1)[1] if _SYNTH_END in content else ""
    tail = ("\n\n" + post.lstrip()) if post.strip() else "\n"
    return pre.rstrip() + tail


def _append_learned_section(skill_name: str, lessons: List[Dict[str, Any]]) -> bool:
    """Enrich an existing TECHNIQUE skill with an evidence-backed learned region."""
    path = _SKILLS_DIR / skill_name / "SKILL.md"
    if not path.exists():
        return False
    region = _learned_region(lessons)
    if any(t in region.lower() for t in _FORBIDDEN_LESSON_TERMS):
        return False
    try:
        content = _strip_learned_region(path.read_text(encoding="utf-8"))
        path.write_text(content.rstrip() + "\n\n" + region + "\n", encoding="utf-8")
        return True
    except OSError:
        return False


def _create_synthesized_skill(sid: str, lessons: List[Dict[str, Any]]) -> bool:
    """Create a brand-new `learned-*` TECHNIQUE skill when no equivalent exists."""
    if not _SKILL_ID_RE.match(sid):
        return False
    scope = str((lessons[0] if lessons else {}).get("scope", "web")).lower()
    desc = (
        f"Auto-synthesized field techniques for {scope}, mined from Batitong's own "
        f"confirmed findings. Additive knowledge; load when hunting {scope}."
    )
    region = _learned_region(lessons)
    frontmatter = (
        "---\n"
        f"name: {sid}\n"
        f"description: {_synth_clean(desc)[:200]}\n"
        "synthesized: true\n"
        "source: batitong-auto\n"
        f"generated_at: {_now_iso()}\n"
        "---\n\n"
    )
    body = (
        f"# {sid} — auto-synthesized skill\n\n"
        "Batitong created this skill from its own repeated, evidence-backed findings "
        "because no equivalent skill existed. Additive technique knowledge only.\n\n"
        + region
        + "\n"
    )
    content = frontmatter + body
    if any(t in content.lower() for t in _FORBIDDEN_LESSON_TERMS):
        return False
    try:
        (_SKILLS_DIR / sid).mkdir(parents=True, exist_ok=True)
        (_SKILLS_DIR / sid / "SKILL.md").write_text(content, encoding="utf-8")
        return True
    except OSError:
        return False


def _prune_stale_candidate_lessons() -> int:
    """Drop dead-weight CANDIDATE lessons that never matured — still 'candidate'
    (never recurred to 'validated'), single-occurrence, and past the stale window
    (_LESSON_STALE_DAYS). Validated lessons are the durable knowledge and are NEVER
    pruned. Keeps the self-improvement store bounded so it compounds SIGNAL, not noise.
    Deterministic; data is git-tracked so it stays auditable/reversible. Returns count."""
    from api.json_storage import load_lessons, save_lessons
    lessons = load_lessons()
    kept: List[Dict[str, Any]] = []
    removed = 0
    for L in lessons:
        if (str(L.get("confidence")) != "validated"
                and int(L.get("occurrences", 1) or 1) <= 1
                and _lesson_is_stale(L)):
            removed += 1
            continue
        kept.append(L)
    if removed:
        save_lessons(kept)
    return removed


def synthesize_skills_from_lessons(max_ops: int = 16) -> Dict[str, Any]:
    """
    Adaptive self-improvement: turn VALIDATED lessons into live skill knowledge.
    Deterministic + governed (see the section header). Returns a summary the UI /
    knowledge graph reflects. Safe to call repeatedly (idempotent).
    """
    from api.json_storage import load_lessons

    # Self-clean first: retire stale never-matured candidates so the store stays
    # signal-dense (bounded), then synthesize skills from the durable validated set.
    _pruned = _prune_stale_candidate_lessons()

    lessons = [
        L for L in load_lessons()
        if str(L.get("confidence")) == "validated" and str(L.get("id", "")).strip()
        and not _lesson_is_stale(L)
    ]
    if not lessons:
        return {"created": [], "updated": [], "validated_lessons": 0}

    existing = _existing_skill_dirs()
    to_existing: Dict[str, List[Dict[str, Any]]] = {}
    to_new: Dict[str, List[Dict[str, Any]]] = {}
    for L in lessons:
        blob = f"{L.get('title','')} {L.get('technique','')} {L.get('trigger','')}".lower()
        if any(t in blob for t in _FORBIDDEN_LESSON_TERMS):
            continue  # defence-in-depth: never synthesize governance-tainted text
        canon = _lesson_canon_category(L)
        match = _match_existing_skill(canon or _lesson_category(L), existing)
        if match:
            # MERGE: enrich the existing skill this category already belongs to.
            to_existing.setdefault(match, []).append(L)
        elif canon:
            # CREATE: a recognized category with no skill yet gets its own skill.
            sid = f"learned-{canon}"[:42].rstrip("-")
            if _SKILL_ID_RE.match(sid):
                to_new.setdefault(sid, []).append(L)
        else:
            # GENERIC: an unclassifiable lesson buckets by scope (never a junk name).
            base = str(L.get("scope", "web")).lower()
            if base not in _ALLOWED_LESSON_SCOPES:
                base = "web"
            sid = f"learned-{base}"[:42].rstrip("-")
            if _SKILL_ID_RE.match(sid):
                to_new.setdefault(sid, []).append(L)

    created: List[str] = []
    updated: List[str] = []
    ops = 0
    for skill_name, ls in to_existing.items():
        if ops >= max_ops:
            break
        if _append_learned_section(skill_name, ls):
            updated.append(skill_name)
            ops += 1
    for sid, ls in to_new.items():
        if ops >= max_ops:
            break
        if sid in existing:
            if _append_learned_section(sid, ls):
                updated.append(sid)
        elif _create_synthesized_skill(sid, ls):
            created.append(sid)
            existing.add(sid)
        ops += 1

    return {
        "created": created,
        "updated": updated,
        "validated_lessons": len(lessons),
        "pruned": _pruned,
        "ts": _now_iso(),
    }


def _skill_is_matured(skill_name: str) -> bool:
    """True when a skill carries an auto-learned (field-synthesized) region — i.e.
    the platform has grown it from its OWN evidence, so it is worth loading first."""
    try:
        return _SYNTH_START in (_SKILLS_DIR / skill_name / "SKILL.md").read_text(
            encoding="utf-8")
    except OSError:
        return False


# Focus-token aliases -> canonical lesson scope, so a launch's real FOCUS wording
# ("web-app", "restapi", "k8s") recalls the right bucket. Vuln-class tokens
# (xss/ssrf/idor/cors/...) are NOT scopes — they are matched by lesson category.
_SCOPE_ALIASES = {
    "web-app": "web", "webapp": "web", "web_app": "web", "webapps": "web",
    "webapplication": "web", "web-application": "web", "website": "web",
    "rest": "api", "restapi": "api", "rest-api": "api", "apis": "api",
    "k8s": "kubernetes", "kube": "kubernetes",
    "ocp": "openshift", "okd": "openshift",
    "google-workspace": "gws", "googleworkspace": "gws", "gsuite": "gws",
    "g-suite": "gws", "workspace": "gws",
    "cicd-supplychain": "cicd", "ci-cd": "cicd", "cicd_supplychain": "cicd",
    "active-directory": "ad", "activedirectory": "ad", "active_directory": "ad",
    "infrastructure": "infra", "network": "infra", "network-services": "infra",
    "container": "docker", "containers": "docker",
    # Specialist FOCUS tokens whose lesson scope differs from the token (kept aligned
    # with the SPECIALIST ID RESOLUTION table so learned recall lands on the right plane).
    "nest": "nodejs", "nestjs": "nodejs", "angular": "nodejs",
    # AI focus tokens -> canonical AI scope (aligned with the launch-form chip values
    # ai-llm / mcp / adversarial-ml so learned yield badges the exact chip).
    "ai": "ai-llm", "llm": "ai-llm", "genai": "ai-llm", "ai-assistant": "ai-llm",
    "ai-redteam": "ai-llm", "llm-fuzzing": "ai-llm", "jailbreak": "ai-llm",
    "agentic": "mcp", "mcp-security": "mcp", "model-context-protocol": "mcp",
    "ml-model": "adversarial-ml", "model-rce": "adversarial-ml", "modelscan": "adversarial-ml",
}


_CAP_REGISTRY_CACHE: Dict[str, Any] = {}  # str(skills_dir) -> {"ts", "data"}
_CAP_REGISTRY_TTL = 60.0


def _registry_token(s: str) -> str:
    """Normalize a frontmatter-declared focus token: lowercase, alnum + hyphen only."""
    return re.sub(r"[^a-z0-9-]+", "", str(s or "").strip().lower()).strip("-")


def _parse_flat_frontmatter(text: str) -> Dict[str, str]:
    """Parse a leading `--- ... ---` frontmatter block into flat lowercase-keyed scalars
    (quotes stripped, comment/continuation lines ignored, first top-level key wins). The
    SINGLE frontmatter parser shared by the skill registry AND the web-api skill/agent
    readers, so the two can never disagree on what a SKILL.md/agent declares."""
    if not text.startswith("---"):
        return {}
    end = text.find("\n---", 3)
    if end < 0:
        return {}
    fm: Dict[str, str] = {}
    for line in text[3:end].splitlines():
        s = line.strip()
        if not s or s.startswith("#") or ":" not in line:
            continue
        k, _, v = line.partition(":")
        k = k.strip().lower()
        if k and k not in fm:  # first (top-level) occurrence wins
            fm[k] = v.strip().strip('"').strip("'")
    return fm


def _read_skill_frontmatter(path: Path) -> Dict[str, str]:
    """Read a SKILL.md's frontmatter (flat scalars). Thin file-reader over the single
    shared parser _parse_flat_frontmatter."""
    try:
        return _parse_flat_frontmatter(path.read_text(encoding="utf-8"))
    except OSError:
        return {}


def capability_registry(skills_dir: Any = None) -> Dict[str, Any]:
    """SELF-REGISTRATION: derive launch chips + focus aliases from each skill's OWN
    frontmatter, so a NEW capability surfaces in the UI + routing from ONE file — no
    hardcoded chip list / alias-map edit. ADDITIVE (extends, never replaces, the static
    tables). Optional flat frontmatter keys:
        focus_aliases: <tok>, <tok>, ...   # tokens that resolve to chip_value
        chip_axis:     tech | attack       # which chip group it renders in
        chip_label:    <display label>
        chip_value:    <focus token>       # defaults to the first focus_alias
        chip_modes:    pentest, bugbounty, redteam   # empty = all modes
        chip_surfaces: web, api, mobile              # empty = all surfaces
    Cached ~60s (skills change rarely)."""
    import time as _t
    base = Path(skills_dir) if skills_dir is not None else _SKILLS_DIR
    ckey = str(base)
    now = _t.time()
    ent = _CAP_REGISTRY_CACHE.get(ckey)
    if ent is not None and now - float(ent.get("ts", 0)) < _CAP_REGISTRY_TTL:
        return ent["data"]
    aliases: Dict[str, str] = {}
    chips: List[Dict[str, Any]] = []
    if base.exists():
        try:
            dirs = sorted(p for p in base.iterdir() if (p / "SKILL.md").exists())
        except OSError:
            dirs = []
        for d in dirs:
            fm = _read_skill_frontmatter(d / "SKILL.md")
            if not fm:
                continue
            fa = [_registry_token(x) for x in re.split(r"[,\s]+", fm.get("focus_aliases", "")) if x.strip()]
            value = _registry_token(fm.get("chip_value", "")) or (fa[0] if fa else "")
            for a in fa:
                if a and value:
                    aliases[a] = value
            axis = fm.get("chip_axis", "").strip().lower()
            label = str(fm.get("chip_label", "")).strip()
            if axis in ("tech", "attack") and value and label:
                chips.append({
                    "axis": axis,
                    "label": label,
                    "value": value,
                    "modes": [_registry_token(m) for m in re.split(r"[,\s]+", fm.get("chip_modes", "")) if m.strip()],
                    "surfaces": [_registry_token(x) for x in re.split(r"[,\s]+", fm.get("chip_surfaces", "")) if x.strip()],
                    "skill": d.name,
                })
    data = {"aliases": aliases, "chips": chips, "count": len(chips)}
    _CAP_REGISTRY_CACHE[ckey] = {"ts": now, "data": data}
    return data


def _focus_scopes_for_token(t: str) -> "set[str]":
    """Map one focus token to the lesson scope(s) it belongs to (allowlist +
    static aliases + skill-registered aliases + plane keywords). Deterministic; only
    ever yields allowlisted scopes."""
    out: "set[str]" = set()
    if not t:
        return out
    if t in _ALLOWED_LESSON_SCOPES:
        out.add(t)
    alias = _SCOPE_ALIASES.get(t)
    if alias:
        out.add(alias)
    # Skill-declared alias (self-registered via frontmatter) -> its canonical scope.
    reg_alias = capability_registry()["aliases"].get(t)
    if reg_alias and reg_alias in _ALLOWED_LESSON_SCOPES:
        out.add(reg_alias)
    # Segment-aware plane match: only share a hyphen/space/underscore-delimited word of
    # length >= 3, so short plane names never substring-collide (e.g. 'ad' must NOT
    # match 'adversarial-ml', 'ai' must NOT match 'ruby-rails'). Exact-name and
    # keyword hits are still honored directly.
    t_segs = {s for s in re.split(r"[-_ ]+", t) if len(s) >= 3}
    for plane, kws in _PLANE_KEYWORDS.items():
        p_segs = {s for s in re.split(r"[-_ ]+", plane) if len(s) >= 3}
        if plane == t or t in kws or (p_segs & t_segs):
            out.add(plane)
    return out


def get_focus_knowledge(focus: Any) -> Dict[str, Any]:
    """LIVE CYCLE — given a launch FOCUS / tech-focus, return the accumulated,
    STILL-FRESH knowledge to RE-USE: validated non-stale lessons + the matured
    (field-learned) skills for that focus. This is how lessons -> skills flow BACK
    into a focused launch so the platform compounds expertise on a tech stack over
    runs. A focus token is matched two ways: as a tech/domain SCOPE (allowlist +
    aliases like web-app->web, k8s->kubernetes) and as a vuln CATEGORY (xss/ssrf/
    idor/cors/... -> lessons tagged with that class). Read-only; deterministic;
    everything is matched against fixed allowlists (no free-text is trusted)."""
    if isinstance(focus, (list, tuple)):
        tokens = [str(t).lower() for t in focus]
    else:
        tokens = re.split(r"[,\s]+", str(focus or "").lower())
    tokens = [re.sub(r"[^a-z0-9_-]", "", t).strip("-_") for t in tokens]
    tokens = [t for t in tokens if t]

    # Focus -> lesson SCOPES (tech/domain) and vuln CATEGORIES (class of bug).
    scopes: "set[str]" = set()
    categories: "set[str]" = set()
    for t in tokens:
        scopes |= _focus_scopes_for_token(t)
        c = _canonical_vuln_category(t)  # xss/ssrf/idor/cors/... -> canonical class
        if c:
            categories.add(c)

    from api.json_storage import load_lessons
    lessons: List[Dict[str, Any]] = []
    for L in load_lessons():
        if str(L.get("confidence")) != "validated" or _lesson_is_stale(L):
            continue
        sc = str(L.get("scope", ""))
        lc = _lesson_canon_category(L)   # stored category, or resolved for legacy
        if sc == "global" or sc in scopes or (lc and lc in categories):
            proj = {k: L.get(k) for k in
                    ("id", "scope", "title", "technique", "occurrences", "last_seen")}
            proj["category"] = L.get("category") or lc
            lessons.append(proj)
    lessons.sort(key=lambda L: -int(L.get("occurrences", 1) or 1))

    # Matured skills: a learned-<token>/<canonical> or an enriched hunt-* skill
    # that actually carries a field-learned region (grown from our own evidence).
    existing = _existing_skill_dirs()
    matured: List[str] = []
    for t in tokens:
        canon = _canonical_vuln_category(t)
        cands = [f"learned-{t}", _match_existing_skill(t, existing)]
        if canon:
            cands += [f"learned-{canon}", _match_existing_skill(canon, existing)]
        for cand in cands:
            if (cand and cand in existing and cand not in matured
                    and _skill_is_matured(cand)):
                matured.append(cand)
        if len(matured) >= 12:
            break

    return {
        "focus": tokens,
        "scopes": sorted(scopes),
        "categories": sorted(categories),
        "lessons": lessons[:30],
        "matured_skills": matured,
        "note": ("Load these matured skills (skill tool) and apply the validated "
                 "lessons as PRIORS ahead of generic methodology — this is field "
                 "knowledge the platform learned on this stack across past runs. They "
                 "are ADVISORY: live fingerprinting / observed evidence on THIS target "
                 "ALWAYS overrides a lesson. If a lesson contradicts what you observe "
                 "here (different version, patched, different stack), trust the live "
                 "observation and skip the lesson — never let memory override evidence."),
    }



def _format_duration(seconds: Any) -> str:
    """Human-readable duration for report document control."""
    try:
        dur = int(seconds or 0)
    except (TypeError, ValueError):
        dur = 0
    if dur <= 0:
        return "N/A"
    h, rem = divmod(dur, 3600)
    m, s = divmod(rem, 60)
    return f"{h}h {m}m" if h else f"{m}m {s}s"


def _patch_report_duration(campaign: Dict[str, Any]) -> None:
    """Ensure an existing report's document control shows the final duration.

    A sub-agent often generates the report first with duration=0 (N/A); the
    orchestrator finalizes later with the real duration and the report is
    preserved. Patch that one line regardless of which path wrote the report.
    """
    rel = str(campaign.get("report_path") or "").strip()
    if not rel:
        return
    path = REPORTS_DIR / Path(rel).name
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return
    patched = re.sub(
        r"\| \*\*Test Duration\*\* \| [^|]*\|",
        f"| **Test Duration** | {_format_duration(campaign.get('duration_seconds'))} |",
        text,
    )
    if patched == text:
        return
    try:
        path.write_text(patched, encoding="utf-8")
        import os as _os
        _os.chmod(path, 0o600)
    except OSError:
        pass


def _campaign_duration_seconds(campaign: Dict[str, Any]) -> int:
    """Derive elapsed seconds from the campaign start when the agent did not
    pass duration_seconds (a common source of 'Test Duration: N/A')."""
    try:
        started = datetime.fromisoformat(
            str(campaign.get("date") or "").replace("Z", "+00:00")
        )
        if started.tzinfo is None:
            started = started.replace(tzinfo=timezone.utc)
        return max(0, int((datetime.now(timezone.utc) - started).total_seconds()))
    except (TypeError, ValueError):
        return 0


def _generate_report_from_db(
    campaign_id: str,
    campaign: Dict[str, Any],
    executive_summary: str = "",
) -> str:
    """
    Generate a full markdown report directly from the DB findings.
    Called automatically by finalize_campaign when the agent passes a file
    path or short reference instead of the actual report content.
    """
    from api.json_storage import VULNERABILITIES_DIR

    vuln_path = VULNERABILITIES_DIR / f"{campaign_id}.json"
    vulns: List[Dict[str, Any]] = _read_json(vuln_path) or []

    target_id = campaign.get("target_id", "unknown")
    target = load_target(target_id)
    host = target.get("host", target_id) if target else target_id

    SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    vulns = sorted(
        vulns,
        key=lambda v: (SEV_ORDER.get(str(v.get("severity", "info")).lower(), 9),
                       -float(v.get("cvss_score") or 0)),
    )

    SEV_LABEL  = {"critical": "CRITICAL", "high": "HIGH", "medium": "MEDIUM",
                  "low": "LOW", "info": "INFO"}
    STAT_LABEL = {"exploited": "**EXPLOITED**", "post_exploited": "**POST-EXPLOITED**",
                  "cleaned_up": "CLEANED-UP", "confirmed": "Confirmed",
                  "suspected": "Suspected", "unconfirmed": "Suspected"}

    def sev(v: Dict) -> str:
        return SEV_LABEL.get(str(v.get("severity", "")).lower(), str(v.get("severity", "")).upper())

    def stat(v: Dict) -> str:
        key = _normalize_finding_status(v.get("status"))
        return STAT_LABEL.get(key, key.replace("_", "-").title())

    stats = campaign.get("stats", {})
    exploited = stats.get("exploited", 0) + stats.get("post_exploited", 0) + stats.get("cleaned_up", 0)
    confirmed = stats.get("confirmed", 0)
    suspected = stats.get("suspected", stats.get("unconfirmed", 0))
    post_exploited = stats.get("post_exploited", 0)
    now = _now_iso()
    engagement_mode = _normalize_engagement_mode(campaign.get("engagement_mode"))
    roe = campaign.get("roe") or _roe_for_mode(engagement_mode)

    L: List[str] = []
    A = L.append

    # ── MANAGEMENT SUMMARY ──────────────────────────────────────────
    overall_risk = campaign.get("overall_risk", "unknown").upper()
    n_crit  = stats.get("critical", 0)
    n_high  = stats.get("high", 0)
    n_total = stats.get("total_findings", len(vulns))

    methodology = _resolve_methodology(campaign.get("methodology"), engagement_mode)
    started = campaign.get("date", now)
    doc_ref = f"BTNG-{campaign_id.upper()}"
    dur_str = _format_duration(campaign.get("duration_seconds"))

    A(f"# {_MODE_REPORT_LABEL.get(engagement_mode, 'Security Assessment')} Report: {host}\n\n")
    A("> **Batitong** · AI-driven autonomous offensive security platform\n\n")
    A("> *Archival snapshot generated at finalize. The always-current, structured "
      "client report (mode-adaptive, with kill-chain and ATT&CK views) is available "
      "in the Batitong dashboard — open the campaign and choose **Report**.*\n\n")
    A("## Document Control\n\n")
    A("| Field | Value |\n|-------|-------|\n")
    A(f"| **Document Reference** | `{doc_ref}` |\n")
    A("| **Classification** | CONFIDENTIAL — Restricted to authorized personnel |\n")
    A(f"| **Target** | `{host}` |\n")
    A(f"| **Campaign** | `{campaign_id}` |\n")
    A(f"| **Engagement Start** | {started} |\n")
    A(f"| **Report Generated** | {now} |\n")
    A(f"| **Test Duration** | {dur_str} |\n")
    A(f"| **Methodology** | {methodology} |\n")
    A(f"| **Engagement Mode** | **{engagement_mode.upper()}** |\n")
    A(f"| **Exploitation Ceiling** | `{roe.get('exploitation_ceiling', 'exploited')}` "
      f"({'post-exploitation authorized' if roe.get('post_exploitation_allowed') else 'no post-exploitation'}) |\n")
    A(f"| **Total Findings** | {n_total} |\n")
    A(f"| **Overall Risk** | **{overall_risk}** |\n\n")
    A("> *This document contains confidential information. Distribution is "
      "restricted to authorized personnel. Unauthorized disclosure, copying, or "
      "distribution is strictly prohibited.*\n\n")
    _destructive_rule = (
        "Destructive actions require explicit written authorization."
        if roe.get("destructive_actions") == "requires_explicit_written_authorization"
        else "Destructive actions are forbidden by this mode."
    )
    A("> **Rules of Engagement.** "
      f"{roe.get('notes', '')} Data-handling: canary/marker data only — no real "
      f"PII exfiltrated. {_destructive_rule}\n\n---\n\n")

    A("## MANAGEMENT SUMMARY\n\n")
    A("> *For non-technical readers and decision-makers.*\n\n")

    _risk = str(overall_risk or "").strip().lower()
    if _risk == "critical":
        posture = "CRITICAL: Immediate Action Required"
        if exploited > 0:
            _validated = (f"{exploited} finding was" if exploited == 1
                          else f"{exploited} findings were")
            posture_text = (
                f"The system tested (**{host}**) presents an **extremely poor security posture**. "
                f"Our team confirmed {n_crit} critical and {n_high} high severity vulnerabilities; "
                f"{_validated} validated with a working proof-of-concept. "
                "Treat the affected data and access paths as compromised and remediate immediately."
            )
        else:
            posture_text = (
                f"The system tested (**{host}**) presents an **extremely poor security posture**. "
                f"Our team confirmed {n_crit} critical and {n_high} high severity vulnerabilities. "
                "These are demonstrated potential and require immediate remediation."
            )
    elif _risk == "high":
        posture = "HIGH: Urgent Remediation Required"
        posture_text = (
            f"The system tested (**{host}**) has significant security weaknesses. "
            f"{n_high} high severity vulnerabilities were identified requiring urgent attention."
        )
    elif _risk == "medium":
        posture = "MEDIUM: Security Improvements Needed"
        posture_text = (
            f"The system tested (**{host}**) has moderate security issues that should be addressed."
        )
    elif _risk == "low":
        posture = "LOW: Hardening Recommended"
        posture_text = (
            f"The system tested (**{host}**) has limited confirmed issues at this time. "
            "The findings are primarily hardening/configuration matters; this does not by "
            "itself prove that no deeper attack path exists."
        )
    else:
        posture = "INFORMATIONAL"
        posture_text = (
            f"No exploitable impact was confirmed against **{host}** in this run. "
            "Coverage and objective gaps, if any, are listed above."
        )
    if engagement_mode == "redteam" and not (n_crit or n_high):
        posture_text += (" The red-team objective (validated kill chain through cleanup) "
                         "was not achieved; see the coverage/objective section.")

    A(f"### Overall Security Posture: {posture}\n\n")
    A(f"{posture_text}\n\n")

    # Top 3 critical findings in plain language
    top3 = [v for v in vulns if str(v.get("severity","")).lower() == "critical"][:3]
    if top3:
        A("### Most Critical Issues\n\n")
        for i, v in enumerate(top3, 1):
            desc = (v.get("description") or "").strip()
            plain = desc[:200] + "..." if len(desc) > 200 else desc
            A(f"**{i}. {v.get('title','')}**  \n{plain}\n\n")

    A("### Required Actions\n\n")
    A("| Timeframe | Action |\n|-----------|--------|\n")
    if n_crit > 0:
        A("| **Today** | Block external access / take offline if possible |\n")
    A("| **This week** | Patch all critical and high severity findings |\n")
    A("| **2 weeks** | Address medium severity findings and security headers |\n")
    A("| **1 month** | Full code review and independent re-test |\n\n---\n\n")

    # ── EXECUTIVE SUMMARY ───────────────────────────────────────────
    # The engagement discipline in the NARRATIVE is derived authoritatively from
    # campaign.engagement_mode — NOT from the agent's free-text, which has drifted
    # in the past (a MODE=pentest run described itself as a "red team assessment").
    A("## 1. EXECUTIVE SUMMARY\n\n")
    # Derive the prose label from the SAME canonical map used for the title so
    # the narrative discipline matches the frontend report exactly.
    _mode_label = _MODE_REPORT_LABEL.get(
        engagement_mode, f"{engagement_mode} engagement").lower()
    A(f"This assessment was conducted as a **{_mode_label}** (engagement mode "
      f"`{engagement_mode}`, exploitation ceiling "
      f"`{roe.get('exploitation_ceiling', 'exploited')}`).\n\n")
    if executive_summary:
        A(f"> {executive_summary}\n\n")
    A(f"**Overall Risk Level: {overall_risk}**\n\n")

    # Standards & methodology (mode-aware, international frameworks) so the
    # engagement is not framed against ISO/NIST/ATT&CK alone.
    A("### Standards & Methodology\n\n")
    A("This engagement was conducted against internationally recognized security "
      "testing standards and frameworks, applied according to the engagement mode:\n\n")
    for fwk in _METHODOLOGY_FRAMEWORKS.get(
        engagement_mode, _METHODOLOGY_FRAMEWORKS["pentest"]
    ):
        A(f"- {fwk}\n")
    A("\nWeb findings follow OWASP WSTG v4.2, mobile-app findings are additionally "
      "assessed against OWASP MASTG v2 / MASVS v2, and every finding is scored with "
      "CVSS v3.1 and mapped to MITRE ATT&CK, CWE and ISO/IEC 27001:2022 Annex A "
      "where applicable.\n\n")

    A("### Findings Summary\n\n")
    A("> Status reflects DEMONSTRATED impact under the exploitation-verification "
      "gate: *suspected* = lead only, *confirmed* = impact proven with evidence, "
      "*exploited* = attacker objective achieved.\n\n")
    A("| Severity | Count | Exploited | Confirmed | Suspected |\n"
      "|----------|-------|-----------|-----------|-----------|\n")

    def _sev_status_count(sev_key: str, *status_keys: str) -> int:
        wanted = set(status_keys)
        return sum(
            1 for v in vulns
            if str(v.get("severity", "")).lower() == sev_key
            and _normalize_finding_status(v.get("status")) in wanted
        )

    for s, label in [("critical","CRITICAL"),("high","HIGH"),("medium","MEDIUM"),("low","LOW"),("info","INFO")]:
        n   = stats.get(s, 0)
        exp = _sev_status_count(s, "exploited", "post_exploited", "cleaned_up")
        con = _sev_status_count(s, "confirmed")
        sus = _sev_status_count(s, "suspected")
        A(f"| {label} | {n} | {exp} | {con} | {sus} |\n")
    A(f"| **TOTAL** | **{n_total}** | **{exploited}** | **{confirmed}** | **{suspected}** |\n\n")
    if post_exploited:
        A(f"> **{post_exploited}** finding(s) reached **post-exploitation** "
          "(privilege escalation / lateral movement / collection) under red-team RoE.\n\n")

    # ── Coverage & completeness (breadth + depth self-audit) ─────────
    cov = compute_coverage(campaign)
    A("### Assessment Coverage & Completeness\n\n")
    A(f"- **Attack-surface planes discovered:** "
      f"{', '.join(cov['planes_discovered']) if cov['planes_discovered'] else 'none'}\n")
    A(f"- **Planes examined:** "
      f"{', '.join(cov['planes_examined']) if cov['planes_examined'] else 'none'} "
      f"(**{cov['coverage_pct']}%** breadth)\n")
    if cov["breadth_gaps"]:
        A(f"- **Breadth gaps (discovered, not examined):** "
          f"`{', '.join(cov['breadth_gaps'])}` — no finding or specialist recorded.\n")
    if cov["memory_breadth_gaps"]:
        A(f"- **Memory gaps (proven in prior runs, absent this run):** "
          f"`{', '.join(cov['memory_breadth_gaps'])}` — re-examine to stay consistent with history.\n")
    if cov.get("memory_finding_gaps"):
        A(f"- **Prior HIGH/CRITICAL findings not re-verified ({len(cov['memory_finding_gaps'])}):** "
          "the same endpoint must be re-tested (or explicitly recorded as not-exploitable) "
          "before this run can claim completeness:\n")
        for g in cov["memory_finding_gaps"][:10]:
            A(f"    - [{g.get('severity','')}] {g.get('title','')} — `{g.get('endpoint','')}`\n")
    if cov["depth_gaps"]:
        A(f"- **Depth gaps ({len(cov['depth_gaps'])}):** exploitable finding(s) left at "
          f"`confirmed` below the `{cov['exploitation_ceiling']}` ceiling:\n")
        for d in cov["depth_gaps"][:10]:
            A(f"    - {d['title']} (`{d['category']}`)\n")
    if cov.get("redteam_gaps"):
        A(f"- **Red-team objective gaps ({len(cov['redteam_gaps'])}):** "
          "a red-team engagement is not complete on low/info findings alone:\n")
        for g in cov["redteam_gaps"]:
            A(f"    - **{g.get('title','')}** — {g.get('detail','')}\n")
    A(f"- **Completeness verdict:** "
      f"**{'COMPLETE' if cov['complete'] else 'INCOMPLETE — gaps above'}**\n\n")
    if engagement_mode == "redteam":
        n_expl = int(stats.get("exploited", 0) or 0)
        n_post = int(stats.get("post_exploited", 0) or 0)
        n_clean = int(stats.get("cleaned_up", 0) or 0)
        A("### Red Team Objective & Cleanup\n\n")
        A(f"- **Exploited objectives:** {n_expl}; **post-exploited:** {n_post}; "
          f"**cleaned up:** {n_clean}\n")
        A(f"- **Kill chains built:** {len(cov.get('chains_built') or [])}\n")
        A(f"- **Footholds recorded:** {len(get_access(campaign_id))}\n")
        if cov.get("redteam_gaps"):
            A("- **Objective verdict:** **NOT ACHIEVED** — the gaps above must be "
              "closed or a forced close must carry a documented written justification.\n\n")
        else:
            A("- **Objective verdict:** validated chain achieved; cleanup evidence "
              "recorded where post-exploitation was performed.\n\n")
    prior = campaign.get("prior_intel") or {}
    # This section is specifically the HIGH/CRITICAL verification checklist. A
    # prior MEDIUM `exploited` finding is not part of it (and must not be labelled
    # "re-verified/closed" when it was never replayed this run).
    prior_high = [
        pf for pf in (prior.get("known_findings") or [])
        if isinstance(pf, dict)
        and _SEV_ORDER.get(str(pf.get("severity") or "").lower(), 9) <= _SEV_ORDER["high"]
    ]
    if prior_high:
        A("### Prior High/Critical Findings (cross-run)\n\n")
        A("Cross-run memory is used as a verification checklist, not as a current "
          "proof. A prior exploited finding is only closed by replaying its exact "
          "request recipe (headers/query/body) this run.\n\n")
        for pf in prior_high[:15]:
            p_ep = _norm_endpoint_key(pf.get("endpoint") or "")
            gap = next(
                (g for g in (cov.get("memory_finding_gaps") or [])
                 if _norm_endpoint_key(g.get("endpoint") or "") == p_ep),
                None,
            )
            verdict = ("**NOT re-verified at required status**" if gap
                       else "re-verified/closed")
            A(f"- **{str(pf.get('severity','')).upper()}** {pf.get('title','')} — "
              f"`{pf.get('endpoint','')}` — prior status: "
              f"`{pf.get('max_status') or pf.get('status') or 'unknown'}` — {verdict}\n")
        A("\n")
    if prior.get("version_conflicts"):
        A("> **Fingerprint consistency:** conflicting versions recorded across runs — "
          + "; ".join(f"{k}: {', '.join(v)}" for k, v in prior["version_conflicts"].items())
          + ". Confirm the live version before quoting one.\n\n")

    A("---\n\n")

    # ── FINDINGS TABLE ───────────────────────────────────────────────
    A("## 2. FINDINGS TABLE\n\n")
    A("| # | ID | Title | Severity | CVSS | Status | Endpoint |\n")
    A("|---|-----|-------|----------|------|--------|----------|\n")
    for i, v in enumerate(vulns):
        cvss  = f"{v['cvss_score']:.1f}" if v.get("cvss_score") else "N/A"
        ep    = (v.get("endpoint") or "").replace("https://","").replace("http://","")
        ep    = ep[:50]+"..." if len(ep)>50 else ep
        title = v.get("title","")[:50]+"..." if len(v.get("title",""))>50 else v.get("title","")
        A(f"| {i+1} | `{v.get('id','')}` | {title} | {sev(v)} | {cvss} | {stat(v)} | `{ep}` |\n")
    _placeholder_findings = [v for v in vulns if _evidence_placeholder_fields(v)]
    if _placeholder_findings:
        A("\n> **Evidence integrity note:** the following finding(s) contain an "
          "agent-written placeholder (`<redacted>` / `***`) in their raw evidence, "
          "so the full detail is unavailable in this archive. The dashboard is the "
          "raw-evidence plane; the provider redactor is automatic. Re-capture and "
          "re-push these findings with the real response or the original "
          "`__BTNG_SEC_*__` token.\n>\n")
        for v in _placeholder_findings[:10]:
            A(f"> - `{v.get('id','')}` — {v.get('title','')[:120]}\n")
    A("\n---\n\n")

    # ── ATTACK CHAINS ────────────────────────────────────────────────
    # Group findings that were pushed with a shared chain id, ordered by step,
    # so the report shows compounding impact instead of isolated findings.
    chains: Dict[str, List[Dict[str, Any]]] = {}
    chain_names: Dict[str, str] = {}
    for v in vulns:
        ch = v.get("chain") or {}
        cid = str(ch.get("id") or "").strip()
        if not cid:
            continue
        chains.setdefault(cid, []).append(v)
        if ch.get("name"):
            chain_names[cid] = str(ch["name"])

    A("## 3. ATTACK CHAINS\n\n")
    if chains:
        A("> Individual findings combine into end-to-end attack paths. Each chain "
          "shows how one weakness enables the next, escalating overall impact.\n\n")
        for idx, (cid, items) in enumerate(chains.items(), 1):
            items = sorted(items, key=lambda x: int((x.get("chain") or {}).get("step") or 0))
            name = chain_names.get(cid, cid)
            A(f"### Chain {idx}: {name}\n\n")
            steps = []
            for it in items:
                step_no = (it.get("chain") or {}).get("step")
                label = it.get("title", it.get("id", "?"))
                st = stat(it).replace("**", "")
                steps.append(f"{step_no}. **{label}** _({st})_")
            A("  \n".join(steps) + "\n\n")
            A("`" + " → ".join(
                str((it.get('chain') or {}).get('name') or it.get('category') or it.get('title', '?'))
                for it in items
            ) + "`\n\n")
    else:
        inferred = _infer_attack_chains(vulns)
        if inferred:
            A("> No explicit multi-step chain was tagged by the operator, so the "
              "following attack paths were **inferred** by correlating related "
              "findings. Analyst review is recommended before client delivery.\n\n")
            for idx, ch in enumerate(inferred, 1):
                A(f"### Inferred Path {idx}: {ch['name']}\n\n")
                lines = []
                for n, (b, it) in enumerate(ch["steps"], 1):
                    st = stat(it).replace("**", "")
                    lines.append(f"{n}. **{it.get('title','?')}** _({b} · {st})_")
                A("  \n".join(lines) + "\n\n")
                A("`" + " → ".join(b for b, _ in ch["steps"]) + "`\n\n")
        else:
            A("> No multi-step attack chains were modeled or inferred for this "
              "engagement. Findings are reported individually in the next section.\n\n")
    A("---\n\n")

    # ── POST-EXPLOITATION (red-team RoE only) ────────────────────────
    postex = [v for v in vulns
              if _normalize_finding_status(v.get("status")) in {"post_exploited", "cleaned_up"}]
    if postex:
        A("## 4. POST-EXPLOITATION ACTIVITY\n\n")
        A("> Performed under **red-team** Rules of Engagement. Data handling used "
          "canary/marker records only — no real user PII was exfiltrated. "
          "Post-exploitation artifacts were removed at close (cleanup).\n\n")
        A("| # | Finding | Status | Scope Reached | Endpoint |\n")
        A("|---|---------|--------|---------------|----------|\n")
        for i, v in enumerate(postex, 1):
            ep = (v.get("endpoint") or "").replace("https://", "").replace("http://", "")
            A(f"| {i} | {v.get('title','')} | {stat(v)} | "
              f"{v.get('plugin_or_component') or v.get('category','')} | `{ep[:50]}` |\n")
        A("\n---\n\n")
        _details_no = 5
    else:
        _details_no = 4

    # ── VULNERABILITY DETAILS ────────────────────────────────────────
    A(f"## {_details_no}. VULNERABILITY DETAILS\n\n")
    for i, v in enumerate(vulns):
        cvss_score = f"{v['cvss_score']:.1f}" if v.get("cvss_score") else "N/A"
        cvss_vec   = v.get("cvss_vector") or "N/A"
        ev         = v.get("evidence", {})
        commands   = ev.get("commands", [])
        raw_req    = (ev.get("raw_request") or "").strip()
        raw_resp   = (ev.get("raw_response") or "").strip()
        logs       = ev.get("logs", [])
        expl       = (ev.get("explanation") or "").strip()
        remediation = (v.get("remediation") or "").strip()
        ep         = v.get("endpoint","N/A")
        ep_d       = ep[:70]+"..." if len(ep)>70 else ep

        A(f"---\n\n### {_details_no}.{i+1}: {v.get('title','')}\n\n")
        A("| Field | Value |\n|-------|-------|\n")
        A(f"| **ID** | `{v.get('id','')}` |\n")
        A(f"| **Severity** | {sev(v)} |\n")
        A(f"| **CVSS Score** | {cvss_score} |\n")
        A(f"| **CVSS Vector** | `{cvss_vec}` |\n")
        A(f"| **Status** | {stat(v)} |\n")
        A(f"| **Category** | `{v.get('category','N/A')}` |\n")
        if v.get("mitre_attack_id"):
            A(f"| **MITRE ATT&CK** | `{v['mitre_attack_id']}` — {v.get('mitre_attack_name','')} |\n")
        if v.get("iso27001_control"):
            A(f"| **ISO 27001** | `{v['iso27001_control']}` |\n")
        A(f"| **Endpoint** | `{ep_d}` |\n")
        if v.get("plugin_or_component"):
            A(f"| **Component** | {v['plugin_or_component']} |\n")
        A(f"| **Discovered by** | `{v.get('discovered_by_agent','N/A')}` |\n")
        A(f"| **Discovered at** | {v.get('discovered_at','N/A')} |\n\n")

        q = v.get("qualification") or {}
        gw = q.get("gate_warnings") or []
        if gw:
            claimed = q.get("claimed_status", "")
            final = q.get("final_status", _normalize_finding_status(v.get("status")))
            A(f"> **Verification gate:** claimed `{claimed}` → recorded `{final}`. "
              + " ".join(str(w) for w in gw) + "\n\n")
        if v.get("potential_severity"):
            A(f"> **Claimed potential severity:** "
              f"`{str(v['potential_severity']).upper()}` — downgraded pending an "
              "objective exploitation artifact (see verification gate).\n\n")

        desc = (v.get("description") or "").strip()
        if desc: A(f"#### Description\n\n{desc}\n\n")
        if expl: A(f"#### Technical Analysis\n\n{expl}\n\n")
        if commands:
            A("#### Exploitation Commands\n\n```bash\n")
            for cmd in commands: A(cmd[:500]+"\n")
            A("```\n\n")
        if raw_req:  A(f"#### Raw Request\n\n```http\n{raw_req[:600]}\n```\n\n")
        if raw_resp: A(f"#### Raw Response\n\n```http\n{raw_resp[:600]}\n```\n\n")
        if logs:
            A("#### Evidence / Logs\n\n```\n")
            for log in logs: A(log[:500]+"\n")
            A("```\n\n")
        # Extracted-data proof (redacted canary/marker data recorded on the finding).
        extracted = ev.get("extracted_data")
        if isinstance(extracted, (dict, list)):
            import json as _json
            extracted_str = _json.dumps(extracted, indent=2)
        else:
            extracted_str = "" if extracted is None else str(extracted)
        extracted_str = extracted_str.strip()
        if extracted_str:
            A("#### Extracted Data / Proof\n\n```\n" + extracted_str[:1500] + "\n```\n\n")
        # Visual proof: embed captured screenshots as images so the evidence is
        # actually visible in the report, not just referenced in prose. Image
        # URLs resolve through the dashboard's authenticated artifact route.
        shots = ev.get("screenshots") or []
        if isinstance(shots, str):
            shots = [shots]
        shots = [str(s).strip() for s in shots if str(s).strip()]
        if shots:
            img_ext = (".png", ".jpg", ".jpeg", ".webp", ".gif")
            images = [s for s in shots if s.split("?", 1)[0].lower().endswith(img_ext)]
            others = [s for s in shots if s not in images]
            A("#### Visual Proof (Screenshots)\n\n")
            for si, s in enumerate(images, 1):
                A(f"![Screenshot {si}: {v.get('title','evidence')}]({s})\n\n")
            for s in others:
                A(f"- [Captured artifact]({s})\n")
            if others:
                A("\n")
        rem_text = remediation or _default_remediation(v.get("category"), v.get("title", ""))
        A(f"#### Remediation\n\n{rem_text}\n\n")

    # ── REMEDIATION ROADMAP ──────────────────────────────────────────
    A(f"---\n\n## {_details_no + 1}. REMEDIATION ROADMAP\n\n")
    for priority, sev_key, timeframe, max_items in [
        ("P0", "critical", "Immediate (< 24h)",       6),
        ("P1", "high",     "Short term (< 1 week)",   6),
        ("P2", "medium",   "Medium term (< 2 weeks)", 5),
        ("P3", "low",      "Long term (< 1 month)",   3),
    ]:
        items = [v for v in vulns if str(v.get("severity","")).lower()==sev_key][:max_items]
        if not items: continue
        A(f"### {priority}: {timeframe}\n\n| Finding | Effort |\n|---------|--------|\n")
        for v in items:
            t = v["title"][:60]+"..." if len(v.get("title",""))>60 else v.get("title","")
            A(f"| {t} | High |\n")
        A("\n")

    A("---\n\n")
    A(f"*Report auto-generated by the Batitong AI Security Platform.*  \n")
    A(f"*Classification: CONFIDENTIAL — Restricted to authorized personnel.*  \n")
    A(f"*Generated: {now}*  \n")
    A(f"*Campaign: {campaign_id} | Target: {host}*  \n")
    A(f"*© Batitong — All rights reserved.*\n")

    # Final pass: strip typographic em/en dashes in favour of plain, human
    # punctuation so the whole deliverable (template + agent-authored finding
    # text) reads naturally and contains no em-dash characters.
    return _humanize_dashes("".join(L))


# -----------------------------------------------------------------------
# 4. Finalize campaign
# -----------------------------------------------------------------------

def finalize_campaign(
    campaign_id: str,
    duration_seconds: int = 0,
    executive_summary: str = "",
    report_markdown: Optional[str] = None,
    agents_dispatched: Optional[List[Dict[str, Any]]] = None,
    final_status: str = "completed",
    force_finalize: bool = False,
    force_reason: str = "",
) -> Dict[str, Any]:
    """
    Finalize a campaign and preserve the intended terminal status.
    Sub-agents must NOT overwrite the orchestrator's final report with partial content.

    When force_finalize is False (the default for an agent-initiated finalize) the
    server REFUSES to close a campaign that still has un-driven exploitation gaps —
    exploitable / CVE findings left below the mode ceiling with no not-exploitable
    verdict. The auto-finalize safety net (launch process exited) and abort pass
    force_finalize=True.
    """
    campaign = load_campaign(campaign_id)
    if not campaign:
        return {"error": f"Campaign {campaign_id} not found"}
    if int(duration_seconds or 0) <= 0:
        duration_seconds = _campaign_duration_seconds(campaign)

    # DEPTH GATE (server-enforced) — turn the orchestrator's soft "finalize FORBIDDEN
    # while a lead is un-driven" instruction into a hard default-deny. Blocks ONLY on
    # exploitation_gaps: a finding in an exploitable category (or naming a CVE) that was
    # never driven to a PoC AND carries no exploitation_verdict. That signal has a clean
    # escape (drive it, or record verdict=not_exploitable + reason), so it will not
    # false-loop on breadth/keyword noise. force_finalize=True bypasses for justified
    # closes (offline target, mode ceiling, every gap a documented proven-negative).
    from api.ablation import ablated as _ablated
    if not force_finalize and not _ablated("coverage_gate"):
        try:
            cov = compute_coverage(campaign)
        except Exception:
            cov = {}
        exploitation_gaps = cov.get("exploitation_gaps") or []
        surface_gaps = cov.get("surface_gaps") or {}
        memory_finding_gaps = cov.get("memory_finding_gaps") or []
        redteam_gaps = cov.get("redteam_gaps") or []
        if exploitation_gaps or surface_gaps or memory_finding_gaps or redteam_gaps:
            parts: List[str] = []
            if exploitation_gaps:
                parts.append(
                    f"{len(exploitation_gaps)} exploitation gap(s): drive EACH to the mode "
                    "ceiling (push status 'exploited' with an objective artifact), OR re-push "
                    "with exploitation_verdict='not_exploitable' (or patched / mitigated / "
                    "false_positive) and a technical exploitation_note."
                )
            if surface_gaps:
                parts.append(
                    "web surface UNDER-ENUMERATED (only "
                    f"{surface_gaps.get('distinct_vuln_classes')}/{surface_gaps.get('min_vuln_classes')} "
                    f"vuln classes and {surface_gaps.get('distinct_endpoints_tested')}/"
                    f"{surface_gaps.get('min_endpoints')} endpoints tested). Keep hunting: walk EVERY "
                    "REST route and client view, and attempt the FOCUS vuln classes not yet covered "
                    "(xss, csrf, idor/bola, access-control, business-logic, redirect, ssrf, injection, "
                    "deserialization, upload …). Push each new finding with evidence."
                )
            if memory_finding_gaps:
                parts.append(
                    f"{len(memory_finding_gaps)} PRIOR HIGH/CRITICAL finding(s) were not "
                    "re-verified at the same endpoint. Re-test each endpoint and either "
                    "re-push the finding with fresh evidence or record "
                    "exploitation_verdict='not_exploitable' with a reason. Do not silently "
                    "downgrade a prior exploited result by testing a different route."
                )
            if redteam_gaps:
                parts.append(
                    "RED TEAM objective incomplete: "
                    + " ".join(str(g.get("detail") or g.get("title") or "") for g in redteam_gaps)
                    + " Achieve a validated exploitable chain (or document every tested avenue "
                      "as a proven-negative) before finalizing; post-exploitation requires cleanup."
                )
            return {
                "blocked": True,
                "reason": "coverage_gate",
                "campaign_id": campaign_id,
                "status": _normalize_campaign_status(campaign.get("status") or "running"),
                "coverage": {
                    "exploitation_gaps": exploitation_gaps,
                    "surface_gaps": surface_gaps,
                    "memory_finding_gaps": memory_finding_gaps,
                    "redteam_gaps": redteam_gaps,
                    "depth_gaps": [d.get("title") for d in (cov.get("depth_gaps") or [])],
                    "chain_gaps": [d.get("title") for d in (cov.get("chain_gaps") or [])],
                    "coverage_pct": cov.get("coverage_pct"),
                    "exploitation_ceiling": cov.get("exploitation_ceiling"),
                },
                "message": (
                    "Finalize REFUSED. " + " ".join(parts)
                    + " Then finalize again. Only if the target is genuinely small/offline or every "
                    "remaining gap is a justified proven-negative, call finalize once more with "
                    "force_finalize=True."
                ),
            }

    # Guard: if a good report (>10KB) already exists, never overwrite with shorter content.
    # This prevents sub-agents (headless-browser, php, etc.) from replacing the
    # orchestrator's full report with their own partial mini-report.
    existing_report_path = campaign.get("report_path", "")
    if existing_report_path:
        try:
            existing_content = load_report_content(existing_report_path) or ""
            if (existing_content
                    and len(existing_content) > 10000
                    and report_markdown is not None
                    and len(str(report_markdown).strip()) < len(existing_content)):
                # Sub-agent or secondary call with shorter content — preserve existing
                # report, but backfill the real duration into its document control.
                # The first finalize often runs with duration_seconds=0 (N/A); a later
                # orchestrator finalize then hits this guard. Leaving N/A is a
                # client-visible inconsistency.
                campaign["duration_seconds"] = max(
                    campaign.get("duration_seconds", 0), duration_seconds)
                if executive_summary:
                    campaign["executive_summary"] = executive_summary
                if duration_seconds > 0:
                    patched = re.sub(
                        r"\| \*\*Test Duration\*\* \| [^|]*\|",
                        f"| **Test Duration** | {_format_duration(duration_seconds)} |",
                        existing_content,
                    )
                    if patched != existing_content:
                        try:
                            report_file = REPORTS_DIR / Path(existing_report_path).name
                            report_file.write_text(patched, encoding="utf-8")
                            import os as _os
                            _os.chmod(report_file, 0o600)
                        except OSError:
                            pass
                save_campaign(campaign)
                return {
                    "campaign_id": campaign_id,
                    "status": campaign.get("status", "running"),
                    "total_findings": campaign.get("stats", {}).get("total_findings", 0),
                    "overall_risk": campaign.get("overall_risk"),
                    "report_path": campaign.get("report_path", ""),
                }
        except Exception:
            pass

    normalized_status = _normalize_campaign_status(final_status)

    # Honest terminal status. A run that CRASHED (final_status='failed') but still
    # preserved findings is NOT a bare failure — it produced partial results (findings
    # + an auto-generated report). Relabel it 'partial' so the UI stops showing a
    # "failed" campaign full of findings, and so a bare 'failed' means "crashed with
    # nothing salvaged". A clean 'completed' / explicit 'aborted' is left untouched.
    if normalized_status == "failed":
        try:
            _salvaged = int((campaign.get("stats") or {}).get("total_findings", 0) or 0)
        except (TypeError, ValueError):
            _salvaged = 0
        if _salvaged > 0:
            normalized_status = "partial"

    campaign["status"] = normalized_status
    campaign["duration_seconds"] = duration_seconds
    campaign["executive_summary"] = executive_summary

    if agents_dispatched:
        # MERGE with the attribution already rolled up from pushed findings.
        # A finalize call that lists only the orchestrator/tester/verifier must
        # not erase the specialists that actually produced findings.
        merged: Dict[str, Dict[str, Any]] = {}
        for a in list(campaign.get("agents_dispatched") or []) + list(agents_dispatched):
            if isinstance(a, str):
                a = {"agent": a, "level": 1}
            if not isinstance(a, dict):
                continue
            name = str(a.get("agent") or a.get("name") or a.get("type") or "").strip().lower()
            if not name:
                continue
            try:
                level = int(a.get("level") or 1)
            except (TypeError, ValueError):
                level = 1
            prior = merged.get(name)
            if prior:
                prior["level"] = max(int(prior.get("level") or 1), level)
            else:
                merged[name] = {**a, "agent": name, "level": level}
        if merged:
            campaign["agents_dispatched"] = list(merged.values())
            campaign["cascade_depth"] = max(
                (int(a.get("level") or 0) for a in merged.values()), default=0)

    # Detect if agent passed a file path / reference instead of actual content.
    # This happens when the agent says "See full report at /output/..." instead
    # of passing the actual markdown. In that case, auto-generate from the DB.
    _is_reference = (
        not report_markdown
        or len(report_markdown.strip()) < 2000
        or report_markdown.strip().startswith("See full report")
        or report_markdown.strip().startswith("Report available")
        or report_markdown.strip().startswith("/")
        or bool(re.match(r"^[a-z][a-z0-9_-]*_report_", report_markdown.strip()))
        or (len(report_markdown.strip()) < 500 and ("report" in report_markdown.lower() or "path" in report_markdown.lower()))
    )

    if _is_reference:
        # Auto-generate the report from the DB findings
        report_markdown = _generate_report_from_db(campaign_id, campaign, executive_summary)

    if report_markdown:
        target_id = campaign.get("target_id", "unknown")
        target = load_target(target_id)
        host = target.get("host", target_id) if target else target_id
        _mode_prefix = _normalize_engagement_mode(campaign.get("engagement_mode"))
        fname = f"{_mode_prefix}_report_{host}_{_today_compact()}-{_time_compact()}.md"
        REPORTS_DIR.mkdir(parents=True, exist_ok=True)
        try:
            import os as _os
            _os.chmod(REPORTS_DIR, 0o700)
        except OSError:
            pass
        _report_path = REPORTS_DIR / fname
        _report_path.write_text(report_markdown, encoding="utf-8")
        try:
            import os as _os
            _os.chmod(_report_path, 0o600)
        except OSError:
            pass
        campaign["report_path"] = f"/reports/{fname}"

    # The report may have been written earlier by a sub-agent with duration=0;
    # patch the final duration line before the campaign is persisted.
    _patch_report_duration(campaign)

    save_campaign(campaign)

    # Persist cumulative cross-run intel onto the target (memory) so the NEXT
    # assessment of this target starts from accumulated knowledge; also compute
    # a coverage summary so the caller/UI sees breadth+depth completeness.
    coverage_summary: Dict[str, Any] = {}
    try:
        tid = campaign.get("target_id")
        if tid:
            tgt = load_target(tid)
            if tgt:
                tgt["intel"] = _aggregate_target_intel(tid)
                tgt["intel_updated_at"] = _now_iso()
                save_target(tgt)
        _cov = compute_coverage(campaign)
        campaign["coverage"] = _cov
        # Honest terminal status: a run that finalized with any open coverage
        # gap is NOT a clean 'completed' campaign. The report already prints
        # "INCOMPLETE"; the dashboard must not disagree. force_finalize is
        # recorded for audit instead of being a silent bypass.
        if not _cov.get("complete") and campaign.get("status") == "completed":
            campaign["status"] = "partial"
            campaign["coverage_incomplete"] = True
        elif campaign.get("status") != "partial":
            campaign.pop("coverage_incomplete", None)
        if force_finalize:
            campaign["force_finalize"] = True
            campaign["force_finalize_reason"] = str(force_reason or "").strip()
        save_campaign(campaign)
        coverage_summary = {
            "coverage_pct": _cov.get("coverage_pct"),
            "complete": _cov.get("complete"),
            "breadth_gaps": _cov.get("breadth_gaps"),
            "memory_breadth_gaps": _cov.get("memory_breadth_gaps"),
            "memory_finding_gaps": [g.get("title") for g in (_cov.get("memory_finding_gaps") or [])],
            "depth_gaps": [d.get("title") for d in _cov.get("depth_gaps", [])],
            "surface_gaps": _cov.get("surface_gaps") or {},
        }
        _mine_lessons_from_campaign(campaign)
        # Adaptive loop: grow/refresh skill knowledge from newly-validated lessons.
        synthesize_skills_from_lessons()
    except Exception:
        pass

    return {
        "campaign_id": campaign_id,
        "status": campaign.get("status", normalized_status),
        "total_findings": campaign.get("stats", {}).get("total_findings", 0),
        "overall_risk": campaign.get("overall_risk"),
        "report_path": campaign.get("report_path", ""),
        "coverage": coverage_summary,
    }


def abort_campaign(campaign_id: str, duration_seconds: int = 0, executive_summary: str = "") -> Dict[str, Any]:
    """Mark a campaign as aborted."""
    return finalize_campaign(
        campaign_id=campaign_id,
        duration_seconds=duration_seconds,
        executive_summary=executive_summary,
        final_status="aborted",
        force_finalize=True,
    )
