"""Durable campaign runtime: retest/continue scheduler + launch admission.

Phase 1 of docs/campaign-runtime.md. This module is intentionally stdlib-only
and has no FastAPI/opencode imports: it is a small deterministic state machine
that `api.http_server` injects callbacks into.

Design constraints (see the contract):
  * one active job per campaign (idempotent scheduling);
  * at-most-one active launch by default, per-provider caps on top;
  * never launch while the source campaign is live or Zen is in account cooldown;
  * state survives a web-api restart and is written atomically (0600/0700);
  * no tool execution, no finding writes, no new egress path.

The runtime is not a distributed queue. It is a single-node control-plane
scheduler; `flock` + atomic replace make it safe for the web-api process and a
CLI test process without pretending to be Postgres.
"""

from __future__ import annotations

import copy
import json
import logging
import os
import re
import threading
import time
import uuid
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Iterator, List, Optional, Tuple

try:  # POSIX-only, matching the Docker runtime. Degrades to process-local locks.
    import fcntl
except ImportError:  # pragma: no cover - non-POSIX developer host
    fcntl = None  # type: ignore[assignment]

logger = logging.getLogger("batitong.campaign_runtime")

SCHEMA_VERSION = 1
MAX_TERMINAL_JOBS = 200
MIN_INTERVAL_S = 300
MAX_DELAY_S = 7 * 24 * 3600
MAX_RUNS = 10
MAX_PROMPT_CHARS = 20000
MAX_REASON_CHARS = 200

_ACTIVE_STATUSES = ("pending", "running")
_TERMINAL_STATUSES = ("done", "failed", "cancelled")
_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,119}$")
_SAFE_MODEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/:-]{0,120}$")
_SAFE_TARGET_RE = re.compile(r"^[A-Za-z0-9_.:/\-\[\]]{1,253}$")


def utcnow_iso(epoch: Optional[float] = None) -> str:
    """UTC ISO-8601 with a trailing Z (second precision is enough)."""
    dt = datetime.fromtimestamp(epoch if epoch is not None else time.time(), tz=timezone.utc)
    return dt.isoformat(timespec="seconds").replace("+00:00", "Z")


def parse_iso(value: Any) -> float:
    """Parse an ISO timestamp; malformed/missing -> 0.0 (never raises)."""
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


def _env_int(name: str, default: int, lo: Optional[int] = None,
             hi: Optional[int] = None) -> int:
    try:
        value = int(str(os.getenv(name, "")).strip() or default)
    except (TypeError, ValueError):
        value = default
    if lo is not None:
        value = max(lo, value)
    if hi is not None:
        value = min(hi, value)
    return value


def _env_float(name: str, default: float, lo: float, hi: float) -> float:
    try:
        value = float(str(os.getenv(name, "")).strip() or default)
    except (TypeError, ValueError):
        value = default
    return max(lo, min(hi, value))


def _clean_reason(value: Any) -> str:
    text = re.sub(r"[\x00-\x1f\x7f]+", " ", str(value or "")).strip()
    return text[:MAX_REASON_CHARS]


def _safe_int(value: Any, default: int = 0) -> int:
    """int() for untrusted state-file values; malformed data never crashes a tick."""
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


@dataclass
class RuntimeConfig:
    """Operator-tunable limits. Defaults preserve the documented single-live model."""

    max_active: int = 1
    max_per_provider: int = 1
    max_attempts: int = 3
    tick_seconds: float = 5.0
    auto_retest: Tuple[str, ...] = ()
    auto_retest_delay_s: int = 900
    auto_retest_max_per_day: int = 2

    @classmethod
    def from_env(cls) -> "RuntimeConfig":
        raw = str(os.getenv("BATITONG_RUNTIME_AUTO_RETEST", "") or "").strip().lower()
        statuses = tuple(
            part.strip() for part in raw.replace(";", ",").split(",")
            if part.strip() in {"failed", "partial"}
        )
        return cls(
            max_active=_env_int("BATITONG_RUNTIME_MAX_ACTIVE", 1, 1, 16),
            max_per_provider=_env_int("BATITONG_RUNTIME_MAX_PER_PROVIDER", 1, 1, 16),
            max_attempts=_env_int("BATITONG_RUNTIME_MAX_ATTEMPTS", 3, 1, 10),
            tick_seconds=_env_float("BATITONG_RUNTIME_TICK_S", 5.0, 1.0, 300.0),
            auto_retest=statuses,
            auto_retest_delay_s=_env_int(
                "BATITONG_RUNTIME_AUTO_RETEST_DELAY_S", 900, 60, MAX_DELAY_S
            ),
            auto_retest_max_per_day=_env_int(
                "BATITONG_RUNTIME_AUTO_RETEST_MAX_PER_DAY", 2, 1, 20
            ),
        )


@dataclass
class RuntimeHooks:
    """Callbacks injected by http_server. Keeping them here avoids import cycles."""

    launch: Callable[[Dict[str, Any]], Tuple[str, int]]
    admit: Callable[[Dict[str, Any]], Tuple[bool, str, int]]
    launch_alive: Callable[[str], bool]
    campaign: Callable[[str], Optional[Dict[str, Any]]]
    now: Callable[[], float] = time.time
    # Optional: true when a newer campaign already exists for the same target.
    newer_campaign: Optional[Callable[[Dict[str, Any]], bool]] = None


def _fresh_state(now: float) -> Dict[str, Any]:
    return {
        "version": SCHEMA_VERSION,
        "updated_at": utcnow_iso(now),
        "started_at": utcnow_iso(now),
        "last_tick_at": "",
        "jobs": [],
        "watermarks": {"auto_terminal": {}, "target_day": {}},
        "stats": {"ticks": 0, "launched": 0, "deferred": 0, "failed": 0},
    }


class CampaignRuntime:
    """Thread-safe, file-backed scheduler with injectable launch/admission hooks."""

    def __init__(self, state_path: Path, hooks: RuntimeHooks,
                 config: Optional[RuntimeConfig] = None) -> None:
        self.path = Path(state_path)
        self.hooks = hooks
        self.cfg = config or RuntimeConfig.from_env()
        self._thread_lock = threading.RLock()
        self._ensure_parent()

    def recover_startup(self) -> None:
        """Requeue jobs that were ``running`` when the previous process died.

        Deliberately NOT called from ``__init__``: importing ``http_server``
        from a CLI/test/health script must not mutate the live queue. The
        web-api startup event calls this exactly once.
        """
        self._update(self._recover_running_on_start_locked)

    # ------------------------------------------------------------------ store
    def _ensure_parent(self) -> None:
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            os.chmod(self.path.parent, 0o700)
        except OSError:
            pass

    @contextmanager
    def _file_lock(self, exclusive: bool = True) -> Iterator[None]:
        if fcntl is None:
            yield
            return
        self._ensure_parent()
        lock_path = self.path.with_name(self.path.name + ".lock")
        mode = fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH
        handle = None
        try:
            handle = open(lock_path, "a+", encoding="utf-8")
            try:
                os.chmod(lock_path, 0o600)
            except OSError:
                pass
            fcntl.flock(handle.fileno(), mode)
        except OSError:
            # Lock-file failure must not brick the scheduler on a read-only
            # filesystem; the in-process lock still serialises this process.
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

    def _read_unlocked(self, now: float) -> Dict[str, Any]:
        try:
            raw = self.path.read_text(encoding="utf-8")
        except FileNotFoundError:
            return _fresh_state(now)
        except OSError as exc:
            logger.warning("runtime state unreadable: %s", exc)
            return _fresh_state(now)
        try:
            data = json.loads(raw)
        except (TypeError, ValueError) as exc:
            self._quarantine_corrupt(exc)
            return _fresh_state(now)
        if not isinstance(data, dict):
            self._quarantine_corrupt("state is not an object")
            return _fresh_state(now)
        return self._normalize(data, now)

    def _quarantine_corrupt(self, exc: Any) -> None:
        try:
            target = self.path.with_name(
                f"{self.path.name}.corrupt.{int(time.time())}"
            )
            os.replace(self.path, target)
            logger.error("runtime state corrupted (%s); moved to %s", exc, target)
        except OSError:
            logger.error("runtime state corrupted (%s); could not quarantine", exc)

    def _normalize(self, data: Dict[str, Any], now: float) -> Dict[str, Any]:
        state = copy.deepcopy(data)
        try:
            version = int(state.get("version") or 0)
        except (TypeError, ValueError):
            version = 0
        # Additive forward-compat: accept newer minor versions, fill missing keys.
        state["version"] = version or SCHEMA_VERSION
        state.setdefault("updated_at", utcnow_iso(now))
        state.setdefault("started_at", utcnow_iso(now))
        state.setdefault("last_tick_at", "")
        if not isinstance(state.get("jobs"), list):
            state["jobs"] = []
        if not isinstance(state.get("watermarks"), dict):
            state["watermarks"] = {}
        state["watermarks"].setdefault("auto_terminal", {})
        state["watermarks"].setdefault("target_day", {})
        if not isinstance(state.get("stats"), dict):
            state["stats"] = {}
        for key in ("ticks", "launched", "deferred", "failed"):
            try:
                state["stats"][key] = int(state["stats"].get(key) or 0)
            except (TypeError, ValueError):
                state["stats"][key] = 0

        clean_jobs: List[Dict[str, Any]] = []
        for job in state["jobs"]:
            if not isinstance(job, dict):
                continue
            jid = str(job.get("id") or "")
            cid = str(job.get("campaign_id") or "")
            if not _SAFE_ID_RE.match(jid) or not _SAFE_ID_RE.match(cid):
                continue
            status = str(job.get("status") or "pending")
            if status not in _ACTIVE_STATUSES + _TERMINAL_STATUSES:
                status = "failed"
            job["id"] = jid
            job["campaign_id"] = cid
            job["status"] = status
            job["runs"] = max(0, _safe_int(job.get("runs"), 0))
            job["attempts"] = max(0, _safe_int(job.get("attempts"), 0))
            job["max_runs"] = max(1, min(MAX_RUNS, _safe_int(job.get("max_runs"), 1)))
            job["max_attempts"] = max(
                1, min(10, _safe_int(job.get("max_attempts"), self.cfg.max_attempts))
            )
            job["interval_seconds"] = max(
                0, min(MAX_DELAY_S, _safe_int(job.get("interval_seconds"), 0))
            )
            clean_jobs.append(job)
        state["jobs"] = clean_jobs
        self._prune_locked(state)
        return state

    def _prune_locked(self, state: Dict[str, Any]) -> None:
        terminal = [j for j in state["jobs"] if j.get("status") in _TERMINAL_STATUSES]
        if len(terminal) <= MAX_TERMINAL_JOBS:
            return
        keep = set()
        for job in sorted(terminal, key=lambda j: str(j.get("created_at") or ""),
                          reverse=True)[:MAX_TERMINAL_JOBS]:
            keep.add(job["id"])
        state["jobs"] = [
            j for j in state["jobs"]
            if j.get("status") not in _TERMINAL_STATUSES or j.get("id") in keep
        ]

    def _write_unlocked(self, state: Dict[str, Any], now: float) -> None:
        # Never downgrade a state file written by a newer additive minor version.
        try:
            current = int(state.get("version") or 0)
        except (TypeError, ValueError):
            current = 0
        state["version"] = max(current, SCHEMA_VERSION)
        state["updated_at"] = utcnow_iso(now)
        self._prune_locked(state)
        self._ensure_parent()
        tmp = self.path.with_name(self.path.name + ".tmp")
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
        os.replace(tmp, self.path)

    def _update(self, fn: Callable[[Dict[str, Any], float], Any]) -> Any:
        with self._thread_lock:
            with self._file_lock(exclusive=True):
                now = self.hooks.now()
                state = self._read_unlocked(now)
                result = fn(state, now)
                self._write_unlocked(state, now)
                return result

    def _read(self) -> Dict[str, Any]:
        # Exclusive even for reads: _read_unlocked may quarantine a corrupt file
        # (rename), which must not race a concurrent writer/reader.
        with self._thread_lock:
            with self._file_lock(exclusive=True):
                return self._read_unlocked(self.hooks.now())

    # ------------------------------------------------------------------ jobs
    @staticmethod
    def _provider_of(model: Any) -> str:
        text = str(model or "").strip()
        return text.split("/", 1)[0] if "/" in text else ""

    def _recover_running_on_start_locked(self, state: Dict[str, Any], now: float) -> None:
        """A web-api restart loses _LAUNCH_PROCS. Requeue running jobs with a grace
        period so admission can see the real in-container worker and avoid a
        double launch. Called once from the web-api startup event."""
        for job in state["jobs"]:
            if job.get("status") != "running":
                continue
            runs = _safe_int(job.get("runs"), 0)
            max_runs = _safe_int(job.get("max_runs"), 1)
            if runs >= max_runs:
                # The one-off retest already consumed its run. Mark it done
                # instead of launching the same campaign twice after a restart.
                job["status"] = "done"
                job["finished_at"] = utcnow_iso(now)
                job["last_error"] = "runtime restarted; launch assumed complete"
            else:
                job["status"] = "pending"
                job["next_run_at"] = utcnow_iso(now + 120)
                job["last_error"] = "requeued after runtime restart"

    def _validate_schedule(self, campaign_id: str, target: str, prompt: str,
                           model: str, delay_seconds: int, interval_seconds: int,
                           max_runs: int) -> Tuple[str, str, str, str, int, int, int]:
        cid = str(campaign_id or "").strip()
        if not _SAFE_ID_RE.match(cid):
            raise ValueError("invalid campaign id")
        tgt = str(target or "").strip()
        if not _SAFE_TARGET_RE.match(tgt):
            raise ValueError("invalid target")
        body = str(prompt or "")
        if not body or len(body) > MAX_PROMPT_CHARS or "\x00" in body:
            raise ValueError("invalid prompt")
        mdl = str(model or "").strip()
        if mdl and not _SAFE_MODEL_RE.match(mdl):
            raise ValueError("invalid model")
        delay = max(0, min(MAX_DELAY_S, int(delay_seconds or 0)))
        interval = max(0, min(MAX_DELAY_S, int(interval_seconds or 0)))
        if 0 < interval < MIN_INTERVAL_S:
            raise ValueError(f"interval must be 0 or >= {MIN_INTERVAL_S}s")
        runs = max(1, min(MAX_RUNS, int(max_runs or 1)))
        return cid, tgt, body, mdl, delay, interval, runs

    def _schedule_locked(self, state: Dict[str, Any], now: float,
                         campaign_id: str, *, target: str, prompt: str,
                         model: str = "", mode: str = "pentest",
                         delay_seconds: int = 0, interval_seconds: int = 0,
                         max_runs: int = 1, reason: str = "operator") -> Dict[str, Any]:
        """Create/update a job. Caller holds the runtime lock and validates input."""
        cid, tgt, body, mdl, delay, interval, runs = self._validate_schedule(
            campaign_id, target, prompt, model, delay_seconds, interval_seconds, max_runs
        )
        why = _clean_reason(reason) or "operator"
        mode_text = str(mode or "pentest").strip().lower()[:32] or "pentest"

        for job in state["jobs"]:
            if job.get("campaign_id") != cid or job.get("status") not in _ACTIVE_STATUSES:
                continue
            # Idempotent update: never duplicate an active job for a campaign.
            job["target"] = tgt
            job["prompt"] = body
            job["model"] = mdl or job.get("model", "")
            job["mode"] = mode_text
            job["reason"] = why
            job["max_runs"] = max(int(job.get("max_runs") or 1), runs)
            if interval:
                job["interval_seconds"] = interval
            if job.get("status") == "pending":
                current_next = parse_iso(job.get("next_run_at"))
                proposed = now + delay
                if current_next > now:
                    # An already-scheduled future run keeps the earlier slot.
                    job["next_run_at"] = utcnow_iso(min(current_next, proposed))
                else:
                    # A job that is already due honours the NEW delay instead of
                    # launching immediately on the next tick.
                    job["next_run_at"] = utcnow_iso(proposed)
            out = copy.deepcopy(job)
            out["deduplicated"] = True
            return out

        job = {
            "id": "job_" + uuid.uuid4().hex[:12],
            "campaign_id": cid,
            "target": tgt,
            "mode": mode_text,
            "prompt": body,
            "model": mdl,
            "reason": why,
            "status": "pending",
            "created_at": utcnow_iso(now),
            "next_run_at": utcnow_iso(now + delay),
            "interval_seconds": interval,
            "max_runs": runs,
            "runs": 0,
            "attempts": 0,
            "max_attempts": self.cfg.max_attempts,
            "last_launch_id": "",
            "last_run_at": "",
            "last_error": "",
            "last_admission": "",
        }
        state["jobs"].append(job)
        return copy.deepcopy(job)

    def schedule(self, campaign_id: str, *, target: str, prompt: str,
                 model: str = "", mode: str = "pentest",
                 delay_seconds: int = 0, interval_seconds: int = 0,
                 max_runs: int = 1, reason: str = "operator") -> Dict[str, Any]:
        """Create or update the single active job for ``campaign_id``."""
        self._validate_schedule(
            campaign_id, target, prompt, model, delay_seconds, interval_seconds, max_runs
        )
        return self._update(lambda state, now: self._schedule_locked(
            state, now, campaign_id, target=target, prompt=prompt, model=model,
            mode=mode, delay_seconds=delay_seconds,
            interval_seconds=interval_seconds, max_runs=max_runs, reason=reason,
        ))

    def cancel(self, job_id: str) -> Optional[Dict[str, Any]]:
        jid = str(job_id or "").strip()
        if not _SAFE_ID_RE.match(jid):
            return None

        def _do(state: Dict[str, Any], now: float) -> Optional[Dict[str, Any]]:
            for job in state["jobs"]:
                if job.get("id") != jid:
                    continue
                if job.get("status") in _ACTIVE_STATUSES:
                    job["status"] = "cancelled"
                    job["cancelled_at"] = utcnow_iso(now)
                    if job.get("last_launch_id"):
                        job["last_error"] = "cancelled; running launch is not killed"
                return copy.deepcopy(job)
            return None

        return self._update(_do)

    def list_jobs(self, campaign_id: Optional[str] = None,
                  limit: int = 100) -> List[Dict[str, Any]]:
        state = self._read()
        jobs = state.get("jobs") or []
        if campaign_id:
            jobs = [j for j in jobs if j.get("campaign_id") == campaign_id]
        jobs = sorted(jobs, key=lambda j: str(j.get("created_at") or ""), reverse=True)
        return [copy.deepcopy(j) for j in jobs[:max(1, min(500, int(limit)))]]

    # ------------------------------------------------------------------ tick
    def _safe_launch_alive(self, launch_id: str) -> bool:
        if not launch_id:
            return False
        try:
            return bool(self.hooks.launch_alive(launch_id))
        except Exception as exc:
            # Fail-safe: assume alive so a hook bug cannot create a duplicate run.
            logger.warning("launch_alive hook failed (%s); assuming alive", exc)
            return True

    def _safe_admit(self, job: Dict[str, Any]) -> Tuple[bool, str, int]:
        try:
            ok, reason, retry = self.hooks.admit(job)
            return bool(ok), str(reason or ""), max(5, min(MAX_DELAY_S, int(retry or 60)))
        except Exception as exc:
            # Fail-safe: deny and retry, never launch into an unknown quota state.
            logger.warning("admit hook failed (%s); deferring", exc)
            return False, f"admission error: {exc}"[:200], 60

    def _count_running_locked(self, state: Dict[str, Any], provider: str = "") -> int:
        total = 0
        for job in state["jobs"]:
            if job.get("status") != "running":
                continue
            if provider and self._provider_of(job.get("model")) != provider:
                continue
            total += 1
        return total

    def tick(self) -> Dict[str, Any]:
        """Reconcile, admit, and launch due jobs. Safe to call repeatedly."""
        summary = {"reconciled": 0, "launched": 0, "deferred": 0, "failed": 0}
        now = self.hooks.now()

        def _do(state: Dict[str, Any], now: float) -> Dict[str, Any]:
            stats = state["stats"]
            stats["ticks"] += 1
            state["last_tick_at"] = utcnow_iso(now)

            # 1) Reconcile running jobs against the real launch process.
            for job in state["jobs"]:
                if job.get("status") != "running":
                    continue
                if self._safe_launch_alive(str(job.get("last_launch_id") or "")):
                    continue
                job["status"] = "done"
                job["finished_at"] = utcnow_iso(now)
                job["last_error"] = job.get("last_error") or ""
                summary["reconciled"] += 1
                interval = int(job.get("interval_seconds") or 0)
                if interval > 0 and int(job.get("runs") or 0) < int(job.get("max_runs") or 1):
                    job["status"] = "pending"
                    job["next_run_at"] = utcnow_iso(now + interval)

            # 2) Launch due jobs in deterministic order.
            due = [
                j for j in state["jobs"]
                if j.get("status") == "pending"
                and parse_iso(j.get("next_run_at")) <= now
            ]
            due.sort(key=lambda j: (parse_iso(j.get("next_run_at")), str(j.get("created_at") or "")))
            for job in due:
                if self._count_running_locked(state) >= self.cfg.max_active:
                    break
                provider = self._provider_of(job.get("model"))
                if provider and self._count_running_locked(state, provider) >= self.cfg.max_per_provider:
                    job["next_run_at"] = utcnow_iso(now + 30)
                    job["last_admission"] = f"provider {provider} cap reached"
                    stats["deferred"] += 1
                    summary["deferred"] += 1
                    continue
                ok, reason, retry = self._safe_admit(job)
                if not ok:
                    job["next_run_at"] = utcnow_iso(now + retry)
                    job["last_admission"] = reason
                    stats["deferred"] += 1
                    summary["deferred"] += 1
                    continue
                try:
                    launch_id, _pid = self.hooks.launch(job)
                except Exception as exc:
                    job["attempts"] = int(job.get("attempts") or 0) + 1
                    job["last_error"] = str(exc)[:500]
                    if job["attempts"] >= int(job.get("max_attempts") or self.cfg.max_attempts):
                        job["status"] = "failed"
                        job["finished_at"] = utcnow_iso(now)
                        stats["failed"] += 1
                        summary["failed"] += 1
                    else:
                        backoff = min(3600, 30 * (2 ** (job["attempts"] - 1)))
                        job["next_run_at"] = utcnow_iso(now + backoff)
                        stats["deferred"] += 1
                        summary["deferred"] += 1
                    continue
                job["status"] = "running"
                job["runs"] = int(job.get("runs") or 0) + 1
                job["attempts"] = 0
                job["last_launch_id"] = str(launch_id or "")
                job["last_run_at"] = utcnow_iso(now)
                job["last_error"] = ""
                job["last_admission"] = ""
                stats["launched"] += 1
                summary["launched"] += 1
            return summary

        return self._update(_do)

    # -------------------------------------------------------------- auto retest
    def note_terminal(self, campaign: Dict[str, Any], status: str, *,
                      prompt: str, model: str = "", mode: str = "pentest",
                      target: str = "") -> Optional[Dict[str, Any]]:
        """Record a terminal campaign and optionally enqueue a bounded retest.

        ``auto_retest`` is empty by default, so this is a no-op unless the
        operator opts in. The watermark + per-target daily cap make the policy
        one-shot and loop-safe.
        """
        cid = str(campaign.get("id") or "").strip()
        if not _SAFE_ID_RE.match(cid):
            return None
        tgt = str(target or campaign.get("target_host") or "").strip()
        want = tuple(self.cfg.auto_retest)
        status_text = str(status or "").strip().lower()
        today = utcnow_iso(self.hooks.now())[:10]

        def _do(state: Dict[str, Any], now: float) -> Optional[Dict[str, Any]]:
            watermarks = state["watermarks"].setdefault("auto_terminal", {})
            if cid in watermarks:
                return None
            entry: Dict[str, Any] = {
                "at": utcnow_iso(now),
                "status": status_text,
                "skipped": "",
            }
            watermarks[cid] = entry
            if status_text not in want:
                entry["skipped"] = "status"
                return None
            if not tgt or not _SAFE_TARGET_RE.match(tgt):
                entry["skipped"] = "target"
                return None
            body = str(prompt or "")
            if not body or len(body) > MAX_PROMPT_CHARS or "\x00" in body:
                entry["skipped"] = "prompt"
                return None
            mdl = str(model or "").strip()
            if mdl and not _SAFE_MODEL_RE.match(mdl):
                entry["skipped"] = "model"
                return None
            if self.hooks.newer_campaign and self.hooks.newer_campaign(campaign):
                entry["skipped"] = "newer_campaign"
                return None
            auto_jobs = [
                j for j in state["jobs"]
                if j.get("reason") == "auto_terminal"
                and j.get("target") == tgt
                and str(j.get("created_at") or "").startswith(today)
            ]
            if len(auto_jobs) >= self.cfg.auto_retest_max_per_day:
                entry["skipped"] = "daily_cap"
                return None
            for job in state["jobs"]:
                if job.get("campaign_id") == cid and job.get("status") in _ACTIVE_STATUSES:
                    entry["skipped"] = "already_scheduled"
                    return copy.deepcopy(job)
            job = self._schedule_locked(
                state, now, cid, target=tgt, prompt=prompt, model=model,
                mode=mode, delay_seconds=self.cfg.auto_retest_delay_s,
                interval_seconds=0, max_runs=1, reason="auto_terminal",
            )
            entry["job_id"] = job["id"]
            day_key = tgt
            state["watermarks"].setdefault("target_day", {})[day_key] = {
                "day": today, "count": len(auto_jobs) + 1,
            }
            return job

        return self._update(_do)

    # ------------------------------------------------------------- status view
    def status(self) -> Dict[str, Any]:
        state = self._read()
        jobs = state.get("jobs") or []
        active = [j for j in jobs if j.get("status") in _ACTIVE_STATUSES]
        by_provider: Dict[str, int] = {}
        running_by_provider: Dict[str, int] = {}
        for job in active:
            provider = self._provider_of(job.get("model")) or "unknown"
            by_provider[provider] = by_provider.get(provider, 0) + 1
            if job.get("status") == "running":
                running_by_provider[provider] = running_by_provider.get(provider, 0) + 1
        next_runs = sorted(
            (parse_iso(j.get("next_run_at")), j) for j in active
            if j.get("status") == "pending" and parse_iso(j.get("next_run_at")) > 0
        )
        return {
            "version": state.get("version", SCHEMA_VERSION),
            "updated_at": state.get("updated_at", ""),
            "started_at": state.get("started_at", ""),
            "last_tick_at": state.get("last_tick_at", ""),
            "limits": {
                "max_active": self.cfg.max_active,
                "max_per_provider": self.cfg.max_per_provider,
                "max_attempts": self.cfg.max_attempts,
                "tick_seconds": self.cfg.tick_seconds,
                "auto_retest": list(self.cfg.auto_retest),
                "auto_retest_delay_s": self.cfg.auto_retest_delay_s,
                "auto_retest_max_per_day": self.cfg.auto_retest_max_per_day,
            },
            "active_jobs": len(active),
            "active_by_provider": by_provider,
            "running_by_provider": running_by_provider,
            "next_run_at": next_runs[0][1].get("next_run_at") if next_runs else "",
            "stats": copy.deepcopy(state.get("stats") or {}),
            "jobs": [copy.deepcopy(j) for j in sorted(
                jobs, key=lambda j: str(j.get("created_at") or ""), reverse=True
            )[:100]],
        }

    def status_for_campaign(self, campaign_id: str) -> List[Dict[str, Any]]:
        return self.list_jobs(campaign_id=campaign_id, limit=50)
