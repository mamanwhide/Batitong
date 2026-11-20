#!/usr/bin/env python3
"""
metrics.py -- read-only feedback-loop-debt / entrenchment diagnostics (P5).

Google "Hidden Technical Debt in Machine Learning Systems" (Sculley et al., NIPS 2015)
warns that adaptive components create FEEDBACK LOOPS that entrench behaviour: a model
that scores well is routed more, accrues more evidence, and is routed even more --
starving exploration and hiding drift (analysis debt / CACE). Batitong's adaptive
model-routing (live_push.get_model_stats) and evidence-gated lesson mining are exactly
such loops. This module QUANTIFIES that debt so an operator can intervene (force
exploration, prune stale stats).

READ-ONLY and deterministic: it imports only the JSON stores, has NO side effects, and
never mutates routing/lessons. It is a DIAGNOSTIC, not a controller.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

# Mirror the live router's constants so the debt view matches real routing behaviour.
_MIN_ROUTE_RUNS = 2
_STALE_DAYS = 45.0            # a stat older than this is "stale" (router half-life ~30d)


def _iso_age_days(ts: str) -> Optional[float]:
    """Age in days of an ISO-8601 timestamp, or None if unparseable."""
    if not ts:
        return None
    try:
        t = datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
    except Exception:
        return None
    if t.tzinfo is None:
        t = t.replace(tzinfo=timezone.utc)
    return max(0.0, (datetime.now(timezone.utc) - t).total_seconds() / 86400.0)


def _gini(values: List[float]) -> float:
    """Gini concentration in [0, 1]: 0 = perfectly even, ->1 = monopolized."""
    vals = sorted(float(v) for v in values if v is not None and v >= 0)
    n = len(vals)
    s = sum(vals)
    if n == 0 or s == 0:
        return 0.0
    cum = sum(i * v for i, v in enumerate(vals, 1))
    return round(max(0.0, (2 * cum) / (n * s) - (n + 1) / n), 4)


def _hhi(values: List[float]) -> float:
    """Herfindahl-Hirschman index in [0, 1]: sum of squared shares (market concentration)."""
    s = sum(v for v in values if v > 0)
    if s <= 0:
        return 0.0
    return round(sum((v / s) ** 2 for v in values if v > 0), 4)


def _clamp01(x: float) -> float:
    return round(max(0.0, min(1.0, x)), 4)


def _routing_entrenchment(stats: Dict[str, Any]) -> Dict[str, Any]:
    """Entrenchment of the model-routing loop, computed over the 'global' bucket."""
    glob = stats.get("global") or {}
    runs = {m: int(d.get("runs", 0)) for m, d in glob.items() if isinstance(d, dict)}
    total_runs = sum(runs.values())
    n_models = len(runs)
    stale = failing = 0
    for _m, d in glob.items():
        if not isinstance(d, dict):
            continue
        age = _iso_age_days(str(d.get("last_used") or ""))
        if age is not None and age > _STALE_DAYS:
            stale += 1
        r = int(d.get("runs", 0))
        f = int(d.get("failures", 0))
        if (r + f) and f / (r + f) >= 0.5:
            failing += 1
    top_model = max(runs, key=runs.get) if runs else None
    top_share = round(runs[top_model] / total_runs, 4) if (total_runs and top_model) else 0.0
    explored = sum(1 for r in runs.values() if r >= _MIN_ROUTE_RUNS)
    exploration_ratio = round(explored / n_models, 4) if n_models else 1.0
    staleness_ratio = round(stale / n_models, 4) if n_models else 0.0
    return {
        "models_seen": n_models,
        "total_runs": total_runs,
        "top_model": top_model,
        "top_model_share": top_share,
        "runs_gini": _gini(list(runs.values())),
        "runs_hhi": _hhi(list(runs.values())),
        "explored_models": explored,
        "exploration_ratio": exploration_ratio,
        "stale_models": stale,
        "staleness_ratio": staleness_ratio,
        "failing_models_still_ranked": failing,
    }


def _lesson_entrenchment(lessons: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Entrenchment of the evidence-gated lesson-mining (self-improvement) loop."""
    by_scope: Dict[str, int] = {}
    validated = stale = 0
    for L in lessons or []:
        if not isinstance(L, dict):
            continue
        sc = str(L.get("scope") or "global").lower()
        by_scope[sc] = by_scope.get(sc, 0) + 1
        if str(L.get("confidence")) == "validated":
            validated += 1
        age = _iso_age_days(str(L.get("last_seen") or L.get("updated_at") or ""))
        if age is not None and age > _STALE_DAYS:
            stale += 1
    total = sum(by_scope.values())
    top_scope = max(by_scope, key=by_scope.get) if by_scope else None
    return {
        "total_lessons": total,
        "scopes": len(by_scope),
        "top_scope": top_scope,
        "top_scope_share": round(by_scope[top_scope] / total, 4) if (total and top_scope) else 0.0,
        "scope_gini": _gini(list(by_scope.values())),
        "validated_ratio": round(validated / total, 4) if total else 0.0,
        "stale_ratio": round(stale / total, 4) if total else 0.0,
    }


def feedback_loop_debt() -> Dict[str, Any]:
    """Quantify the entrenchment / feedback-loop debt of Batitong's adaptive loops.

    Returns component metrics (routing + lesson entrenchment), a debt score in [0, 1]
    with a low/moderate/high label, and actionable recommendations. Read-only."""
    try:
        from api.json_storage import load_model_stats, load_lessons
        stats = load_model_stats() or {}
        lessons = load_lessons() or []
    except Exception:
        stats, lessons = {}, []

    routing = _routing_entrenchment(stats)
    lesson = _lesson_entrenchment(lessons)

    # Debt = model dominance + run inequality + exploration deficit + staleness.
    debt = _clamp01(
        0.35 * routing["top_model_share"]
        + 0.20 * routing["runs_gini"]
        + 0.25 * (1.0 - routing["exploration_ratio"])
        + 0.20 * routing["staleness_ratio"]
    )
    label = "low" if debt < 0.33 else ("moderate" if debt < 0.66 else "high")

    recs: List[str] = []
    thin_evidence = routing["total_runs"] < 2 * max(1, routing["models_seen"])
    if thin_evidence:
        recs.append("Routing evidence is still thin — the debt score reads low by construction; "
                    "keep exploring so the ranking is earned, not assumed.")
    if routing["top_model_share"] >= 0.6 and routing["models_seen"] > 1:
        recs.append(f"Routing is entrenched on '{routing['top_model']}' "
                    f"({int(routing['top_model_share'] * 100)}% of runs) — force exploration "
                    "(rotate a fresh model in for a few campaigns) to avoid monopoly lock-in.")
    if routing["exploration_ratio"] < 0.34 and routing["models_seen"] > 2:
        recs.append("Most models are under-trialled (< min-route-runs): the loop exploits a few "
                    "and explores little. Trial the cold models before trusting the ranking.")
    if routing["staleness_ratio"] >= 0.34:
        recs.append("A large share of routing stats are stale — prune/refresh so retired-provider "
                    "scores stop steering current routing (drift / analysis debt).")
    if routing["failing_models_still_ranked"]:
        recs.append(f"{routing['failing_models_still_ranked']} model(s) with >=50% failure rate are "
                    "still in the stats — reliability erosion; confirm they are de-ranked.")
    if lesson["total_lessons"] and lesson["top_scope_share"] >= 0.6 and lesson["scopes"] > 1:
        recs.append(f"Lesson mining is concentrated on scope '{lesson['top_scope']}' "
                    f"({int(lesson['top_scope_share'] * 100)}%) — the self-improvement loop may "
                    "entrench one plane; diversify coverage.")
    if not recs:
        recs.append("No significant feedback-loop debt detected — adaptive loops look balanced.")

    return {
        "debt_score": debt,
        "debt_label": label,
        "routing_entrenchment": routing,
        "lesson_entrenchment": lesson,
        "recommendations": recs,
        "notes": ("Read-only diagnostic. Higher debt = adaptive loops (model routing / lesson "
                  "mining) risk entrenching a local optimum; act on the recommendations to restore "
                  "exploration. Ref: Sculley et al., 'Hidden Technical Debt in ML Systems', 2015."),
    }
