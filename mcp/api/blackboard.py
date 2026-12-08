"""Durable campaign blackboard: facts, intents, and hints.

Phase 2A of docs/campaign-runtime.md. Inspired by Cairn's Facts/Intents/Hints
model, but additive: the existing campaign lifecycle, E1 evidence gate, E2
coverage gate, and prompt-driven orchestration remain authoritative.

What this module adds:
  * a durable per-campaign work graph (not a second source of findings);
  * intent leases with generation fencing so two specialists cannot silently
    work the same objective, and a stale worker cannot complete a re-leased one;
  * deterministic projection of facts from the existing vulnerability,
    infrastructure, and access stores (summaries only — never raw secrets);
  * explicit hints from the operator/planner.

The blackboard is advisory. It never pushes findings, changes campaign status,
or bypasses RoE. The MCP server is the only writer in production; the web-api
reads snapshots for the dashboard.

Storage: ``mcp/data/blackboard/<campaign_id>.json`` (0600, atomic replace,
per-campaign ``flock``). Projected facts are computed on read and not persisted.
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
import re
import threading
import time
import uuid
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from api import json_storage as store

try:  # POSIX-only, matching the Docker runtime.
    import fcntl
except ImportError:  # pragma: no cover - non-POSIX developer host
    fcntl = None  # type: ignore[assignment]

SCHEMA_VERSION = 1
MAX_FACTS = 500
MAX_INTENTS = 200
MAX_HINTS = 100
MAX_VALUE_CHARS = 4000
MAX_TEXT_CHARS = 2000
MAX_TITLE_CHARS = 200
MAX_OBJECTIVE_CHARS = 1000
MAX_DEPENDS = 8
MAX_LEASE_SECONDS = 24 * 3600
MIN_LEASE_SECONDS = 60

_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,119}$")
_SAFE_SLUG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$")
_OPEN_STATUSES = ("proposed", "claimed", "running")
_TERMINAL_STATUSES = ("done", "blocked", "abandoned")
_ALL_STATUSES = _OPEN_STATUSES + _TERMINAL_STATUSES
_FINISH_STATUSES = ("done", "blocked", "abandoned", "released")
_CONFIDENCE = ("suspected", "confirmed")


def utcnow_iso(epoch: Optional[float] = None) -> str:
    dt = datetime.fromtimestamp(epoch if epoch is not None else time.time(), tz=timezone.utc)
    return dt.isoformat(timespec="seconds").replace("+00:00", "Z")


def parse_iso(value: Any) -> float:
    if not value:
        return 0.0
    try:
        text = str(value).strip().replace("Z", "+00:00")
        dt = datetime.fromisoformat(text)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    except (TypeError, ValueError):
        return 0.0


def _safe_int(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _clean_text(value: Any, limit: int) -> str:
    text = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]+", " ", str(value or "")).strip()
    return text[:limit]


def _slug(value: Any, limit: int = 64, fallback: str = "") -> str:
    text = _clean_text(value, limit).lower()
    text = re.sub(r"[^a-z0-9_.:-]+", "-", text).strip("-")
    return text[:limit] or fallback


def _stable_id(prefix: str, *parts: Any) -> str:
    raw = "\x1f".join(str(p or "") for p in parts)
    return f"{prefix}_{hashlib.sha256(raw.encode('utf-8')).hexdigest()[:12]}"


def _json_safe(value: Any) -> Any:
    """Make a value JSON-serialisable and bounded; reject a runaway payload."""
    try:
        raw = json.dumps(value, ensure_ascii=False, default=str)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"value is not JSON-serialisable: {exc}") from exc
    if len(raw) > MAX_VALUE_CHARS:
        raise ValueError(f"value too large (>{MAX_VALUE_CHARS} chars)")
    return json.loads(raw)


@dataclass
class Loaders:
    """Read-only accessors used to project facts from the existing stores."""

    campaign: Callable[[str], Optional[Dict[str, Any]]]
    target: Callable[[str], Optional[Dict[str, Any]]]
    vulnerabilities: Callable[[str], List[Dict[str, Any]]]
    infrastructure: Callable[[str], List[Dict[str, Any]]]
    access: Callable[[str], List[Dict[str, Any]]]


def default_loaders() -> Loaders:
    return Loaders(
        campaign=store.load_campaign,
        target=store.load_target,
        vulnerabilities=store.load_vulnerabilities,
        infrastructure=store.load_infrastructure,
        access=store.load_access,
    )


def _fresh(cid: str, now: float) -> Dict[str, Any]:
    return {
        "version": SCHEMA_VERSION,
        "campaign_id": cid,
        "updated_at": utcnow_iso(now),
        "facts": [],
        "intents": [],
        "hints": [],
    }


class BlackboardStore:
    """File-backed, lease-aware campaign blackboard."""

    def __init__(self, root: Optional[Path] = None, loaders: Optional[Loaders] = None,
                 now: Callable[[], float] = time.time) -> None:
        self.root = Path(root) if root else (store.DATA_DIR / "blackboard")
        self.loaders = loaders or default_loaders()
        self.now = now
        self._thread_lock = threading.RLock()

    # ------------------------------------------------------------------ store
    def _ensure_root(self) -> None:
        try:
            self.root.mkdir(parents=True, exist_ok=True)
            os.chmod(self.root, 0o700)
        except OSError:
            pass

    def _path(self, cid: str) -> Path:
        return self.root / f"{cid}.json"

    def _lock_path(self, cid: str) -> Path:
        return self.root / f"{cid}.lock"

    @contextmanager
    def _file_lock(self, cid: str):
        if fcntl is None:
            yield
            return
        self._ensure_root()
        handle = None
        try:
            handle = open(self._lock_path(cid), "a+", encoding="utf-8")
            try:
                os.chmod(self._lock_path(cid), 0o600)
            except OSError:
                pass
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
        except OSError:
            handle = None
        try:
            yield
        finally:
            if handle is not None:
                try:
                    fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
                except OSError:
                    pass
                handle.close()

    @staticmethod
    def _validate_cid(campaign_id: str) -> str:
        cid = str(campaign_id or "").strip()
        if not _SAFE_ID_RE.match(cid):
            raise ValueError("invalid campaign id")
        return cid

    def _read_unlocked(self, cid: str) -> Dict[str, Any]:
        try:
            data = json.loads(self._path(cid).read_text(encoding="utf-8"))
        except FileNotFoundError:
            return _fresh(cid, self.now())
        except (OSError, ValueError):
            return _fresh(cid, self.now())
        if not isinstance(data, dict):
            return _fresh(cid, self.now())
        return self._normalize(cid, data, self.now())

    def _write_unlocked(self, cid: str, state: Dict[str, Any], now: float) -> None:
        self._ensure_root()
        try:
            current = int(state.get("version") or 0)
        except (TypeError, ValueError):
            current = 0
        state["version"] = max(current, SCHEMA_VERSION)
        state["campaign_id"] = cid
        state["updated_at"] = utcnow_iso(now)
        self._prune(state)
        tmp = self._path(cid).with_name(self._path(cid).name + ".tmp")
        with open(tmp, "w", encoding="utf-8") as handle:
            json.dump(state, handle, indent=2, ensure_ascii=False)
            handle.flush()
            try:
                os.fsync(handle.fileno())
            except OSError:
                pass
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        os.replace(tmp, self._path(cid))

    def _update(self, cid: str, fn: Callable[[Dict[str, Any], float], Any]) -> Any:
        with self._thread_lock:
            with self._file_lock(cid):
                now = self.now()
                state = self._read_unlocked(cid)
                result = fn(state, now)
                self._write_unlocked(cid, state, now)
                return result

    def _read(self, cid: str) -> Dict[str, Any]:
        with self._thread_lock:
            with self._file_lock(cid):
                return self._read_unlocked(cid)

    def _normalize(self, cid: str, data: Dict[str, Any], now: float) -> Dict[str, Any]:
        state = copy.deepcopy(data)
        state["campaign_id"] = cid
        state["version"] = max(
            SCHEMA_VERSION, _safe_int(state.get("version"), SCHEMA_VERSION)
        )
        state.setdefault("updated_at", utcnow_iso(now))
        facts = state.get("facts") if isinstance(state.get("facts"), list) else []
        intents = state.get("intents") if isinstance(state.get("intents"), list) else []
        hints = state.get("hints") if isinstance(state.get("hints"), list) else []

        clean_facts: List[Dict[str, Any]] = []
        for fact in facts:
            if not isinstance(fact, dict):
                continue
            fid = str(fact.get("id") or "")
            kind = _slug(fact.get("kind"), 32, "observation")
            key = _clean_text(fact.get("key"), 160)
            if not _SAFE_ID_RE.match(fid) or not key:
                continue
            clean_facts.append({
                "id": fid,
                "kind": kind,
                "key": key,
                "value": fact.get("value") if isinstance(fact.get("value"), (dict, list, str, int, float, bool)) else {},
                "source": _slug(fact.get("source"), 32, "agent"),
                "confidence": fact.get("confidence") if fact.get("confidence") in _CONFIDENCE else "suspected",
                "created_at": str(fact.get("created_at") or utcnow_iso(now)),
                "updated_at": str(fact.get("updated_at") or utcnow_iso(now)),
            })

        clean_intents: List[Dict[str, Any]] = []
        for intent in intents:
            if not isinstance(intent, dict):
                continue
            iid = str(intent.get("id") or "")
            title = _clean_text(intent.get("title"), MAX_TITLE_CHARS)
            if not _SAFE_ID_RE.match(iid) or not title:
                continue
            status = str(intent.get("status") or "proposed")
            if status not in _ALL_STATUSES:
                status = "proposed"
            lease = intent.get("lease") if isinstance(intent.get("lease"), dict) else {}
            expires = str(lease.get("expires_at") or "")
            depends_raw = intent.get("depends_on")
            if isinstance(depends_raw, str):
                depends_raw = re.split(r"[\s,;]+", depends_raw)
            elif not isinstance(depends_raw, list):
                depends_raw = []
            clean_intents.append({
                "id": iid,
                "title": title,
                "objective": _clean_text(intent.get("objective"), MAX_OBJECTIVE_CHARS),
                "plane": _slug(intent.get("plane"), 32, ""),
                "specialist": _slug(intent.get("specialist"), 64, ""),
                "priority": max(1, min(5, _safe_int(intent.get("priority"), 3))),
                "status": status,
                "depends_on": [
                    d for d in depends_raw
                    if isinstance(d, str) and _SAFE_ID_RE.match(d)
                ][:MAX_DEPENDS],
                "evidence_gap": _clean_text(intent.get("evidence_gap"), 500),
                "fingerprint": str(intent.get("fingerprint") or ""),
                "lease": {
                    "owner": _clean_text(lease.get("owner"), 80),
                    "generation": max(0, _safe_int(lease.get("generation"), 0)),
                    "expires_at": expires,
                },
                "created_at": str(intent.get("created_at") or utcnow_iso(now)),
                "updated_at": str(intent.get("updated_at") or utcnow_iso(now)),
                "finished_at": str(intent.get("finished_at") or ""),
                "outcome": _clean_text(intent.get("outcome"), 1000),
                "result_fact_id": _clean_text(intent.get("result_fact_id"), 120),
            })

        clean_hints: List[Dict[str, Any]] = []
        for hint in hints:
            if not isinstance(hint, dict):
                continue
            hid = str(hint.get("id") or "")
            text = _clean_text(hint.get("text"), MAX_TEXT_CHARS)
            if not _SAFE_ID_RE.match(hid) or not text:
                continue
            clean_hints.append({
                "id": hid,
                "text": text,
                "source": _slug(hint.get("source"), 32, "operator"),
                "created_at": str(hint.get("created_at") or utcnow_iso(now)),
            })

        state["facts"] = clean_facts
        state["intents"] = clean_intents
        state["hints"] = clean_hints
        self._prune(state)
        return state

    @staticmethod
    def _prune(state: Dict[str, Any]) -> None:
        if len(state.get("facts") or []) > MAX_FACTS:
            state["facts"] = state["facts"][-MAX_FACTS:]
        if len(state.get("hints") or []) > MAX_HINTS:
            state["hints"] = state["hints"][-MAX_HINTS:]
        intents = state.get("intents") or []
        if len(intents) > MAX_INTENTS:
            terminal = [i for i in intents if i.get("status") in _TERMINAL_STATUSES]
            drop = set()
            for intent in sorted(terminal, key=lambda i: str(i.get("created_at") or "")):
                if len(intents) - len(drop) <= MAX_INTENTS:
                    break
                drop.add(intent.get("id"))
            state["intents"] = [i for i in intents if i.get("id") not in drop][-MAX_INTENTS:]

    # ------------------------------------------------------------------ facts
    def add_fact(self, campaign_id: str, *, kind: str, key: str, value: Any,
                 source: str = "agent", confidence: str = "suspected") -> Dict[str, Any]:
        cid = self._validate_cid(campaign_id)
        kind_s = _slug(kind, 32, "observation")
        key_s = _clean_text(key, 160)
        if not key_s:
            raise ValueError("fact key is required")
        value_s = _json_safe(value if value is not None else {})
        source_s = _slug(source, 32, "agent")
        conf = confidence if confidence in _CONFIDENCE else "suspected"
        fid = _stable_id("fact", kind_s, key_s)

        def _do(state: Dict[str, Any], now: float) -> Dict[str, Any]:
            for fact in state["facts"]:
                if fact.get("id") != fid:
                    continue
                fact["value"] = value_s
                fact["source"] = source_s
                fact["confidence"] = conf
                fact["updated_at"] = utcnow_iso(now)
                out = copy.deepcopy(fact)
                out["deduplicated"] = True
                return out
            if len(state["facts"]) >= MAX_FACTS:
                raise ValueError(f"fact cap reached ({MAX_FACTS})")
            fact = {
                "id": fid,
                "kind": kind_s,
                "key": key_s,
                "value": value_s,
                "source": source_s,
                "confidence": conf,
                "created_at": utcnow_iso(now),
                "updated_at": utcnow_iso(now),
            }
            state["facts"].append(fact)
            return copy.deepcopy(fact)

        return self._update(cid, _do)

    def add_hint(self, campaign_id: str, *, text: str, source: str = "operator") -> Dict[str, Any]:
        cid = self._validate_cid(campaign_id)
        body = _clean_text(text, MAX_TEXT_CHARS)
        if not body:
            raise ValueError("hint text is required")
        source_s = _slug(source, 32, "operator")
        hid = _stable_id("hint", body.lower())

        def _do(state: Dict[str, Any], now: float) -> Dict[str, Any]:
            for hint in state["hints"]:
                if hint.get("id") == hid:
                    out = copy.deepcopy(hint)
                    out["deduplicated"] = True
                    return out
            if len(state["hints"]) >= MAX_HINTS:
                raise ValueError(f"hint cap reached ({MAX_HINTS})")
            hint = {
                "id": hid,
                "text": body,
                "source": source_s,
                "created_at": utcnow_iso(now),
            }
            state["hints"].append(hint)
            return copy.deepcopy(hint)

        return self._update(cid, _do)

    # ---------------------------------------------------------------- intents
    @staticmethod
    def _fingerprint(title: str, plane: str, specialist: str, objective: str,
                     dedupe_key: str = "") -> str:
        raw = "\x1f".join([
            _clean_text(title, MAX_TITLE_CHARS).lower(),
            _slug(plane, 32, ""),
            _slug(specialist, 64, ""),
            _clean_text(objective, MAX_OBJECTIVE_CHARS).lower(),
            _clean_text(dedupe_key, 200).lower(),
        ])
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:24]

    @staticmethod
    def _depends_list(value: Any) -> List[str]:
        if isinstance(value, str):
            raw = re.split(r"[\s,;]+", value)
        elif isinstance(value, (list, tuple)):
            raw = list(value)
        else:
            raw = []
        out: List[str] = []
        for item in raw:
            text = str(item or "").strip()
            if text and _SAFE_ID_RE.match(text) and text not in out:
                out.append(text)
        return out[:MAX_DEPENDS]

    def propose_intent(self, campaign_id: str, *, title: str, objective: str = "",
                       plane: str = "", specialist: str = "", priority: int = 3,
                       depends_on: Any = None, evidence_gap: str = "",
                       dedupe_key: str = "") -> Dict[str, Any]:
        cid = self._validate_cid(campaign_id)
        title_s = _clean_text(title, MAX_TITLE_CHARS)
        if not title_s:
            raise ValueError("intent title is required")
        objective_s = _clean_text(objective, MAX_OBJECTIVE_CHARS)
        plane_s = _slug(plane, 32, "")
        specialist_s = _slug(specialist, 64, "")
        priority_s = max(1, min(5, _safe_int(priority, 3)))
        depends = self._depends_list(depends_on)
        gap_s = _clean_text(evidence_gap, 500)
        fingerprint = self._fingerprint(title_s, plane_s, specialist_s, objective_s, dedupe_key)

        def _do(state: Dict[str, Any], now: float) -> Dict[str, Any]:
            for intent in state["intents"]:
                if intent.get("status") in _OPEN_STATUSES and intent.get("fingerprint") == fingerprint:
                    out = copy.deepcopy(intent)
                    out["deduplicated"] = True
                    return out
            intent = {
                "id": "intent_" + uuid.uuid4().hex[:12],
                "title": title_s,
                "objective": objective_s,
                "plane": plane_s,
                "specialist": specialist_s,
                "priority": priority_s,
                "status": "proposed",
                "depends_on": depends,
                "evidence_gap": gap_s,
                "fingerprint": fingerprint,
                "lease": {"owner": "", "generation": 0, "expires_at": ""},
                "created_at": utcnow_iso(now),
                "updated_at": utcnow_iso(now),
                "finished_at": "",
                "outcome": "",
                "result_fact_id": "",
            }
            state["intents"].append(intent)
            return copy.deepcopy(intent)

        return self._update(cid, _do)

    def claim_intent(self, campaign_id: str, *, intent_id: str, owner: str,
                     lease_seconds: int = 900) -> Dict[str, Any]:
        cid = self._validate_cid(campaign_id)
        iid = str(intent_id or "").strip()
        owner_s = _clean_text(owner, 80)
        if not _SAFE_ID_RE.match(iid):
            return {"ok": False, "error": "invalid intent id"}
        if not owner_s:
            return {"ok": False, "error": "owner is required"}
        lease_s = max(MIN_LEASE_SECONDS, min(MAX_LEASE_SECONDS, _safe_int(lease_seconds, 900)))

        def _do(state: Dict[str, Any], now: float) -> Dict[str, Any]:
            for intent in state["intents"]:
                if intent.get("id") != iid:
                    continue
                if intent.get("status") in _TERMINAL_STATUSES:
                    return {"ok": False, "error": "intent already finished", "intent": copy.deepcopy(intent)}
                lease = intent.get("lease") or {}
                current_owner = str(lease.get("owner") or "")
                expires = parse_iso(lease.get("expires_at"))
                if current_owner and expires > now and current_owner != owner_s:
                    return {
                        "ok": False,
                        "error": "leased",
                        "intent": copy.deepcopy(intent),
                        "leased_until": lease.get("expires_at"),
                    }
                generation = _safe_int(lease.get("generation"), 0) + 1
                intent["lease"] = {
                    "owner": owner_s,
                    "generation": generation,
                    "expires_at": utcnow_iso(now + lease_s),
                }
                intent["status"] = "claimed"
                intent["updated_at"] = utcnow_iso(now)
                return {
                    "ok": True,
                    "intent": copy.deepcopy(intent),
                    "generation": generation,
                    "expires_at": intent["lease"]["expires_at"],
                }
            return {"ok": False, "error": "intent not found"}

        return self._update(cid, _do)

    def finish_intent(self, campaign_id: str, *, intent_id: str, owner: str,
                      generation: int, status: str = "done", outcome: str = "",
                      fact_id: str = "") -> Dict[str, Any]:
        cid = self._validate_cid(campaign_id)
        iid = str(intent_id or "").strip()
        owner_s = _clean_text(owner, 80)
        gen = _safe_int(generation, -1)
        status_s = str(status or "done").strip().lower()
        if not _SAFE_ID_RE.match(iid):
            return {"ok": False, "error": "invalid intent id"}
        if status_s not in _FINISH_STATUSES:
            return {"ok": False, "error": f"invalid status (use {', '.join(_FINISH_STATUSES)})"}
        if not owner_s:
            return {"ok": False, "error": "owner is required"}

        def _do(state: Dict[str, Any], now: float) -> Dict[str, Any]:
            for intent in state["intents"]:
                if intent.get("id") != iid:
                    continue
                lease = intent.get("lease") or {}
                if str(lease.get("owner") or "") != owner_s or _safe_int(lease.get("generation"), -1) != gen:
                    return {
                        "ok": False,
                        "error": "stale_lease",
                        "intent": copy.deepcopy(intent),
                        "current_generation": _safe_int(lease.get("generation"), 0),
                    }
                intent["status"] = "proposed" if status_s == "released" else status_s
                intent["lease"] = {"owner": "", "generation": gen, "expires_at": ""}
                intent["updated_at"] = utcnow_iso(now)
                intent["finished_at"] = "" if status_s == "released" else utcnow_iso(now)
                intent["outcome"] = _clean_text(outcome, 1000)
                intent["result_fact_id"] = _clean_text(fact_id, 120)
                return {"ok": True, "intent": copy.deepcopy(intent)}
            return {"ok": False, "error": "intent not found"}

        return self._update(cid, _do)

    # -------------------------------------------------------------- projection
    def _projected_facts(self, cid: str) -> List[Dict[str, Any]]:
        facts: List[Dict[str, Any]] = []
        now_iso = utcnow_iso(self.now())
        try:
            campaign = self.loaders.campaign(cid) or {}
        except Exception:
            campaign = {}
        target = {}
        try:
            target = self.loaders.target(str(campaign.get("target_id") or "")) or {}
        except Exception:
            target = {}
        host = str(target.get("host") or "")
        ip = str(target.get("ip") or "")
        if host or ip:
            facts.append({
                "id": "fact_asset_target",
                "kind": "asset",
                "key": host or ip,
                "value": {
                    "host": host,
                    "ip": ip,
                    "project_id": str(campaign.get("project_id") or ""),
                    "target_id": str(campaign.get("target_id") or ""),
                    "engagement_mode": str(campaign.get("engagement_mode") or ""),
                },
                "source": "projection",
                "confidence": "confirmed",
                "created_at": now_iso,
                "updated_at": now_iso,
                "projected": True,
            })

        try:
            vulns = self.loaders.vulnerabilities(cid) or []
        except Exception:
            vulns = []
        for vuln in vulns[:MAX_FACTS]:
            if not isinstance(vuln, dict):
                continue
            title = _clean_text(vuln.get("title"), MAX_TITLE_CHARS)
            if not title:
                continue
            key = str(vuln.get("id") or vuln.get("node_id") or _stable_id("finding", title))
            status = str(vuln.get("status") or "suspected")
            facts.append({
                "id": "fact_finding_" + re.sub(r"[^A-Za-z0-9_.:-]", "_", key)[:80],
                "kind": "finding",
                "key": key,
                "value": {
                    "title": title,
                    "severity": str(vuln.get("severity") or ""),
                    "status": status,
                    "category": str(vuln.get("category") or ""),
                    "cvss_score": vuln.get("cvss_score"),
                },
                "source": "projection",
                "confidence": "confirmed" if status in {
                    "confirmed", "exploited", "post_exploited", "cleaned_up"
                } else "suspected",
                "created_at": now_iso,
                "updated_at": now_iso,
                "projected": True,
            })

        try:
            infra = self.loaders.infrastructure(cid) or []
        except Exception:
            infra = []
        for node in infra[:MAX_FACTS]:
            if not isinstance(node, dict) or not node.get("id"):
                continue
            facts.append({
                "id": "fact_asset_" + re.sub(r"[^A-Za-z0-9_.:-]", "_", str(node.get("id")))[:80],
                "kind": "asset",
                "key": str(node.get("id")),
                "value": {
                    "node_type": str(node.get("node_type") or ""),
                    "label": _clean_text(node.get("label") or node.get("title"), 160),
                    "host": str(node.get("host") or ""),
                    "ip": str(node.get("ip") or ""),
                    "port": node.get("port"),
                    "service": str(node.get("service") or ""),
                },
                "source": "projection",
                "confidence": "confirmed",
                "created_at": now_iso,
                "updated_at": now_iso,
                "projected": True,
            })

        try:
            access = self.loaders.access(cid) or []
        except Exception:
            access = []
        for item in access[:MAX_FACTS]:
            if not isinstance(item, dict) or not item.get("id"):
                continue
            # NEVER copy ``value``: it can contain credentials/tokens. The
            # blackboard is an index of what exists, not a second loot store.
            facts.append({
                "id": "fact_access_" + re.sub(r"[^A-Za-z0-9_.:-]", "_", str(item.get("id")))[:80],
                "kind": "access",
                "key": str(item.get("id")),
                "value": {
                    "kind": str(item.get("kind") or ""),
                    "obtained_from": _clean_text(item.get("obtained_from"), 300),
                    "scope": _clean_text(item.get("scope"), 300),
                    "usable_for": _clean_text(item.get("usable_for"), 300),
                    "privilege": str(item.get("privilege") or ""),
                    "finding_ids": (
                        list(item.get("finding_ids"))[:20]
                        if isinstance(item.get("finding_ids"), list) else []
                    ),
                },
                "source": "projection",
                "confidence": "confirmed",
                "created_at": now_iso,
                "updated_at": now_iso,
                "projected": True,
            })
        return facts

    # ------------------------------------------------------------------ views
    def _dispatch_audit(self, cid: str) -> Dict[str, Any]:
        """Read the plugin's dispatch-gate audit (allowed/denied task calls).

        The gate plugin appends one small JSON line per decision. This is
        observability only; the blackboard never trusts it for leases.
        """
        path = self.root / f"{cid}.dispatch.jsonl"
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            return {"allowed": 0, "denied": 0, "events": []}
        allowed = denied = 0
        events: List[Dict[str, Any]] = []
        for line in lines:
            try:
                item = json.loads(line)
            except (TypeError, ValueError):
                continue
            if not isinstance(item, dict):
                continue
            decision = str(item.get("decision") or "")
            if decision == "allow":
                allowed += 1
            elif decision == "deny":
                denied += 1
            if len(events) < 200:
                events.append({
                    "ts": str(item.get("ts") or ""),
                    "decision": decision,
                    "reason": _clean_text(item.get("reason"), 200),
                    "subagent": _clean_text(item.get("subagent"), 80),
                    "intent": _clean_text(item.get("intent"), 120),
                    "owner": _clean_text(item.get("owner"), 80),
                    "generation": _safe_int(item.get("generation"), 0),
                })
        return {"allowed": allowed, "denied": denied, "events": events[-40:]}

    def snapshot(self, campaign_id: str, *, include_projection: bool = True) -> Dict[str, Any]:
        cid = self._validate_cid(campaign_id)
        state = self._read(cid)
        explicit = state.get("facts") or []
        projected = self._projected_facts(cid) if include_projection else []
        by_id: Dict[str, Dict[str, Any]] = {f["id"]: f for f in projected}
        for fact in explicit:
            by_id[fact["id"]] = fact
        facts = sorted(by_id.values(), key=lambda f: (str(f.get("kind") or ""), str(f.get("key") or "")))
        intents = sorted(
            state.get("intents") or [],
            key=lambda i: (
                0 if i.get("status") in _OPEN_STATUSES else 1,
                _safe_int(i.get("priority"), 3),
                str(i.get("created_at") or ""),
            ),
        )
        now = self.now()
        expired = [
            i for i in intents
            if (i.get("lease") or {}).get("owner")
            and parse_iso((i.get("lease") or {}).get("expires_at")) <= now
        ]
        open_intents = [i for i in intents if i.get("status") in _OPEN_STATUSES]
        by_status: Dict[str, int] = {}
        for intent in intents:
            status = str(intent.get("status") or "proposed")
            by_status[status] = by_status.get(status, 0) + 1
        by_kind: Dict[str, int] = {}
        for fact in facts:
            kind = str(fact.get("kind") or "observation")
            by_kind[kind] = by_kind.get(kind, 0) + 1
        return {
            "campaign_id": cid,
            "version": state.get("version", SCHEMA_VERSION),
            "updated_at": state.get("updated_at", ""),
            "counts": {
                "facts": len(facts),
                "facts_explicit": len(explicit),
                "facts_projected": len(projected),
                "facts_by_kind": by_kind,
                "intents": len(intents),
                "intents_by_status": by_status,
                "open_intents": len(open_intents),
                "hints": len(state.get("hints") or []),
                "expired_leases": len(expired),
            },
            "open_intents": open_intents,
            "intents": intents,
            "facts": facts,
            "hints": list(state.get("hints") or []),
            "dispatch_audit": self._dispatch_audit(cid),
            "lease_warnings": [
                {"intent_id": i.get("id"), "owner": (i.get("lease") or {}).get("owner"),
                 "expired_at": (i.get("lease") or {}).get("expires_at")}
                for i in expired
            ],
            "next_actions": [
                {
                    "intent_id": i.get("id"),
                    "title": i.get("title"),
                    "priority": i.get("priority"),
                    "specialist": i.get("specialist"),
                    "status": i.get("status"),
                }
                for i in open_intents[:3]
            ],
        }

    def seed_intents(self, campaign_id: str, directives: List[Dict[str, Any]],
                     max_intents: int = 8) -> Dict[str, Any]:
        """Turn next_moves dispatch directives into deduped intents (bounded)."""
        cid = self._validate_cid(campaign_id)
        cap = max(1, min(20, _safe_int(max_intents, 8)))
        created: List[Dict[str, Any]] = []
        existing: List[Dict[str, Any]] = []

        def _do(state: Dict[str, Any], now: float) -> Dict[str, Any]:
            for directive in directives:
                if len(created) + len(existing) >= cap:
                    break
                if not isinstance(directive, dict):
                    continue
                kind = _slug(directive.get("kind"), 32, "dispatch")
                specialist = _slug(directive.get("specialist"), 64, "")
                objective = _clean_text(
                    directive.get("objective") or directive.get("next_step"), MAX_OBJECTIVE_CHARS
                )
                target = _clean_text(directive.get("target_finding"), 120)
                title = _clean_text(
                    f"{kind}: {specialist or 'specialist'} — {objective or target}", MAX_TITLE_CHARS
                )
                if not title:
                    continue
                fingerprint = self._fingerprint(title, "", specialist, objective, target)
                match = next(
                    (i for i in state["intents"]
                     if i.get("status") in _OPEN_STATUSES and i.get("fingerprint") == fingerprint),
                    None,
                )
                if match:
                    existing.append(copy.deepcopy(match))
                    continue
                priority = max(1, min(5, _safe_int(directive.get("priority"), 3)))
                intent = {
                    "id": "intent_" + uuid.uuid4().hex[:12],
                    "title": title,
                    "objective": objective,
                    "plane": _slug(directive.get("plane"), 32, ""),
                    "specialist": specialist,
                    "priority": priority,
                    "status": "proposed",
                    "depends_on": self._depends_list(directive.get("depends_on")),
                    "evidence_gap": _clean_text(directive.get("evidence_gap"), 500),
                    "fingerprint": fingerprint,
                    "lease": {"owner": "", "generation": 0, "expires_at": ""},
                    "created_at": utcnow_iso(now),
                    "updated_at": utcnow_iso(now),
                    "finished_at": "",
                    "outcome": "",
                    "result_fact_id": "",
                }
                state["intents"].append(intent)
                created.append(copy.deepcopy(intent))
            return {"created": created, "existing": existing, "count": len(created) + len(existing)}

        return self._update(cid, _do)


# Production singleton used by the MCP tools and the read-only dashboard API.
BLACKBOARD = BlackboardStore()
