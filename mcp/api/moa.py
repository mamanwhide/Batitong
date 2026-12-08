"""
Mixture-of-Agents (MoA) consult layer — proposer → aggregator over free models.

Hermes-inspired adaptive reasoning: a single model can be wrong on a borderline
security decision (is this finding a true positive? is this path exploitable?).
`consult()` asks the SAME question to N independent free zen models in parallel
(the *proposers*), then a single *aggregator* run reconciles their answers into
one best-calibrated verdict with a confidence label.

Design guarantees (this module is intentionally boring/deterministic):
  * Control flow is fully deterministic — only the model text is non-deterministic.
  * Bounded: at most _MAX_PROPOSERS proposer runs + 1 aggregator run, each with a
    hard subprocess timeout; proposers run concurrently in a small thread pool.
  * Tool-free & lifecycle-free: proposer/aggregator runs use the `oracle` agent
    (mcp: [] + all tools denied) so a consult can NEVER touch the campaign
    lifecycle, spawn tools, or recurse into another consult.
  * Input is sanitised + length-capped; a prompt-injection in the question can at
    most bias the free-text answer (the oracle has no capabilities to abuse).

Runs INSIDE the opencode container (same place the batitong MCP server lives), so
it invokes the local `opencode` binary directly — no docker exec needed.
"""

from __future__ import annotations

import concurrent.futures as _futures
import os
import re
import subprocess
import time
from typing import Any, Dict, List, Optional

# --------------------------------------------------------------------------- #
# Configuration
# --------------------------------------------------------------------------- #
_OPENCODE_BIN = os.getenv("BATITONG_OPENCODE_BIN", "/usr/local/bin/opencode")
_ORACLE_AGENT = "oracle"

_MIN_PROPOSERS = 2
_MAX_PROPOSERS = 3
_CONSULT_TIMEOUT = 120            # seconds per single model run
_MODELS_TIMEOUT = 25             # seconds for `opencode models`
_MAX_INPUT_CHARS = 6000          # cap question / context each
_MAX_ANSWER_CHARS = 4000         # cap a single model's returned answer

_FREE_MODEL_RE = re.compile(r"^opencode/[a-z0-9._-]*-free$")
_SAFE_MODEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/:-]{0,120}$")
# opencode prints a "> <agent> · <model>" boot banner before the answer.
_BANNER_RE = re.compile(r"^\s*>\s+\S+\s+·\s+.+$", re.MULTILINE)
_CONFIDENCE_RE = re.compile(r"CONFIDENCE\s*=\s*(high|medium|low)", re.IGNORECASE)
_VERDICT_RE = re.compile(r"VERDICT\s*=\s*([A-Za-z_-]+)", re.IGNORECASE)

# A consult must never be used to rewrite governance; the oracle is tool-less so
# this is defence-in-depth only (it just annotates, it does not execute).
_PREFERRED_AGGREGATOR = "opencode/deepseek-v4.1-flash-free"

_FALLBACK_MODELS = [
    "opencode/deepseek-v4.1-flash-free",
    "opencode/mimo-v2.6-flash-free",
    "opencode/longcat-2.5-free",
]

_MOA_EXCLUDED_MODELS = {
    "opencode/beam-free",
    "opencode/deepseek-v4-flash-free",
    "opencode/ling-3.0-flash-fin-free",
    "opencode/fledge-alpha-free",
}


# --------------------------------------------------------------------------- #
# Model discovery
# --------------------------------------------------------------------------- #
def _free_models() -> List[str]:
    """Return the currently-available free zen models, deepseek-v4.1-flash-free first."""
    try:
        # --pure avoids the OpenCode plugin loader (which can hang `models`).
        out = subprocess.run(
            [_OPENCODE_BIN, "--pure", "models", "opencode"],
            capture_output=True, text=True, timeout=_MODELS_TIMEOUT,
        )
    except Exception:
        return list(_FALLBACK_MODELS)
    models: List[str] = []
    for line in (out.stdout or "").splitlines():
        m = line.strip()
        if _FREE_MODEL_RE.match(m) and m not in _MOA_EXCLUDED_MODELS and m not in models:
            models.append(m)
    if not models:
        return list(_FALLBACK_MODELS)
    # Prefer the most reliable model as the aggregator / first proposer.
    models.sort(key=lambda m: (m != _PREFERRED_AGGREGATOR, m))
    return models


def _select_proposers(models: List[str], n: int) -> List[str]:
    """Pick up to n DISTINCT models. Never pad with duplicates: the same model
    answering twice is not an independent panel — a genuine 1-model panel (in which
    consult() skips aggregation) beats a fake 2-model one, so proposer DIVERSITY is
    real, not simulated."""
    chosen: List[str] = []
    for m in models:
        if m not in chosen:
            chosen.append(m)
        if len(chosen) >= n:
            break
    return chosen


def _best_aggregator(ok_models: List[str]) -> Optional[str]:
    """Prefer the empirically BEST-performing free model as the reconciler, so the
    panel's decision-maker is the strongest available model rather than an arbitrary
    proposer (a weak aggregator must not overrule stronger proposers). Returns None
    when routing has no evidence yet, or the best model was not on this panel."""
    try:
        from api.live_push import best_model_for_scopes
        best = best_model_for_scopes([], min_runs=1)
    except Exception:
        best = None
    return best if best in ok_models else None


# --------------------------------------------------------------------------- #
# Single oracle run
# --------------------------------------------------------------------------- #
def _run_oracle(model: str, prompt: str) -> Dict[str, Any]:
    """Run one tool-free `opencode run --agent oracle` and return its answer."""
    if not _SAFE_MODEL_RE.match(model or ""):
        return {"model": model, "answer": "", "ok": False, "error": "bad model id"}
    try:
        run_cwd = "/opt/batitong/workspace" if os.path.isdir("/opt/batitong/workspace") else None
        proc = subprocess.run(
            [_OPENCODE_BIN, "run", prompt,
             "--agent", _ORACLE_AGENT, "--model", model],
            cwd=run_cwd,
            capture_output=True, text=True, timeout=_CONSULT_TIMEOUT,
        )
    except subprocess.TimeoutExpired:
        return {"model": model, "answer": "", "ok": False, "error": "timeout"}
    except Exception as exc:  # noqa: BLE001 - never let a consult crash the caller
        return {"model": model, "answer": "", "ok": False, "error": str(exc)[:200]}
    raw = proc.stdout or ""
    answer = _BANNER_RE.sub("", raw).strip()[:_MAX_ANSWER_CHARS]
    ok = bool(answer) and proc.returncode == 0
    return {"model": model, "answer": answer, "ok": ok}


# --------------------------------------------------------------------------- #
# Prompt builders (server-side, deterministic)
# --------------------------------------------------------------------------- #
def _proposer_prompt(question: str, context: str) -> str:
    ctx = f"CONTEXT / EVIDENCE:\n{context}\n\n" if context else ""
    return (
        "You are an independent security reasoning proposer in a panel of experts.\n"
        f"{ctx}QUESTION:\n{question}\n\n"
        "Answer directly, rigorously and concisely, grounded ONLY in the evidence "
        "given. If the question asks whether something is exploitable/valid, begin "
        "your answer with `VERDICT=<yes|no|uncertain>` then a specific justification. "
        "State explicitly if the evidence is insufficient. Do not use any tools."
    )


def _aggregator_prompt(question: str, ok_props: List[Dict[str, Any]]) -> str:
    joined = "\n\n".join(
        f"[Proposer {i + 1} · {p['model']}]\n{p['answer']}"
        for i, p in enumerate(ok_props)
    )
    return (
        "You are the AGGREGATOR of a Mixture-of-Agents panel. Several independent "
        "proposers answered the same security question below. Reconcile them into a "
        "single best-calibrated answer: weigh evidence-grounded reasoning over "
        "assertion, note where they disagree, and do not invent facts none of them "
        "cited.\n\n"
        f"QUESTION:\n{question}\n\n"
        f"PROPOSER ANSWERS:\n{joined}\n\n"
        "Give the final answer. If a verdict is applicable, begin with "
        "`VERDICT=<yes|no|uncertain>`. END with a line `CONFIDENCE=<high|medium|low>` "
        "reflecting proposer agreement AND evidence strength."
    )


def _agreement(ok_props: List[Dict[str, Any]]) -> Optional[float]:
    """Fraction of proposers sharing the majority VERDICT token (None if none)."""
    verdicts = []
    for p in ok_props:
        m = _VERDICT_RE.search(p["answer"])
        if m:
            verdicts.append(m.group(1).strip().lower())
    if not verdicts:
        return None
    top = max(set(verdicts), key=verdicts.count)
    return round(verdicts.count(top) / len(verdicts), 2)


# --------------------------------------------------------------------------- #
# Public API￼￼
# --------------------------------------------------------------------------- #
def consult(
    question: str,
    context: str = "",
    proposers: int = 2,
    aggregate: bool = True,
) -> Dict[str, Any]:
    """Ask N free-model proposers the same question, then aggregate their answers.

    Returns a dict with: final, confidence, agreement, proposers, proposals[...],
    aggregator_model, elapsed_seconds — or an `error` key on total failure.
    """
    from api.ablation import ablated as _ablated
    if _ablated("moa"):
        # E3 Mixture-of-Agents adjudication OFF (ablation arm): no proposer/aggregator
        # panel is convened; the caller falls back to the single executor's judgement.
        return {
            "final": "", "confidence": "none", "agreement": 0.0,
            "proposers": [], "proposals": [], "aggregator_model": None,
            "elapsed_seconds": 0.0, "ablated": "moa",
        }
    q = (question or "").strip()[:_MAX_INPUT_CHARS]
    ctx = (context or "").strip()[:_MAX_INPUT_CHARS]
    if not q:
        return {"error": "empty question", "final": "", "confidence": "none"}

    n = max(_MIN_PROPOSERS, min(int(proposers or _MIN_PROPOSERS), _MAX_PROPOSERS))
    models = _free_models()
    if not models:
        return {"error": "no free models available", "final": "", "confidence": "none"}
    chosen = _select_proposers(models, n)

    prompt = _proposer_prompt(q, ctx)
    started = time.time()
    proposals: List[Dict[str, Any]] = []
    with _futures.ThreadPoolExecutor(max_workers=n) as pool:
        futs = {pool.submit(_run_oracle, m, prompt): m for m in chosen}
        for fut in _futures.as_completed(futs):
            proposals.append(fut.result())
    # keep proposals in the deterministic order the models were chosen
    order = {m: i for i, m in enumerate(chosen)}
    proposals.sort(key=lambda p: order.get(p["model"], 99))

    ok_props = [p for p in proposals if p.get("ok")]
    result: Dict[str, Any] = {
        "question": q,
        "proposers": chosen,
        "proposals": proposals,
        "agreement": _agreement(ok_props),
        "elapsed_seconds": round(time.time() - started, 1),
    }

    if not ok_props:
        result.update(final="", confidence="none", aggregator_model=None,
                      error="all proposers failed")
        return result

    if not aggregate or len(ok_props) == 1:
        result.update(final=ok_props[0]["answer"], confidence="single",
                      aggregator_model=None)
        return result

    agg_model = _best_aggregator([p["model"] for p in ok_props]) or ok_props[0]["model"]
    agg = _run_oracle(agg_model, _aggregator_prompt(q, ok_props))
    if agg.get("ok"):
        conf = _CONFIDENCE_RE.search(agg["answer"])
        result.update(
            final=agg["answer"],
            confidence=conf.group(1).lower() if conf else "medium",
            aggregator_model=agg_model,
        )
    else:
        # Aggregator failed — fall back to the strongest single proposal.
        result.update(final=ok_props[0]["answer"], confidence="low",
                      aggregator_model=None, aggregator_failed=True)
    result["elapsed_seconds"] = round(time.time() - started, 1)
    return result
