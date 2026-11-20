#!/usr/bin/env python3
"""
ablation.py -- central, read-only switchboard for the PGRS ablation experiment.

A single environment variable, ``BATITONG_ABLATE``, disables one (or more) of the
nine deterministic PGRS controls so a controlled arm can be run and compared with
``full``. The production default is EMPTY -> nothing is ablated, every control is
active. This module has NO side effects and imports only ``os``.

  BATITONG_ABLATE=""                 -> full system (default; all nine controls on)
  BATITONG_ABLATE="verifier"         -> E1 executor-independent evidence gate OFF
  BATITONG_ABLATE="coverage_gate"    -> E2 finalisation/coverage guard OFF
  BATITONG_ABLATE="moa"              -> E3 Mixture-of-Agents adjudication OFF
  BATITONG_ABLATE="routing"          -> E4 adaptive per-plane routing OFF
  BATITONG_ABLATE="fallback"         -> E5 resilience watchdog / fail-over OFF
  BATITONG_ABLATE="selfimprove"      -> E6 evidence-gated lesson mining OFF
  BATITONG_ABLATE="evaloptimizer"    -> E7 evaluator-optimizer re-attempt loop OFF
  BATITONG_ABLATE="composition"      -> E8 composition advisor (chain/next-move) OFF
  BATITONG_ABLATE="redispatch"       -> E9 active-mandate dispatch directives OFF
  BATITONG_ABLATE="verifier,coverage_gate,moa,routing,fallback,selfimprove,evaloptimizer,composition,redispatch"
                                     -> no-scaffold (raw free-model executor baseline)

Companion env vars stamped onto the campaign record at init (see
``live_push.init_live_campaign``) so ``Research/metrics.py`` can group by arm with
no fragile correlation step:
  BATITONG_ARM               -> the arm label (e.g. "full", "no-scaffold")
  BATITONG_EXPERIMENT_SEED   -> replicate seed for repeated-measures runs
"""
from __future__ import annotations

import os
from typing import List, Optional

# The nine deterministic controls of the PGRS pattern (E1..E9).
COMPONENTS = ("verifier", "coverage_gate", "moa", "routing", "fallback", "selfimprove",
              "evaloptimizer", "composition", "redispatch")


def _disabled_set() -> set:
    """Parse BATITONG_ABLATE (comma/semicolon separated) into a lowercase set."""
    raw = os.getenv("BATITONG_ABLATE", "") or ""
    return {tok.strip().lower() for tok in raw.replace(";", ",").split(",") if tok.strip()}


def ablated(component: str) -> bool:
    """True when ``component`` is disabled for this run (production default: False)."""
    return component.strip().lower() in _disabled_set()


def active_ablations() -> List[str]:
    """The recognised PGRS components currently disabled (sorted, for the record)."""
    return sorted(_disabled_set() & set(COMPONENTS))


def arm() -> str:
    """Experiment-arm label to stamp on the campaign (empty in production)."""
    return (os.getenv("BATITONG_ARM", "") or "").strip()


def seed() -> Optional[object]:
    """Replicate seed to stamp on the campaign, if any (int when numeric)."""
    s = (os.getenv("BATITONG_EXPERIMENT_SEED", "") or "").strip()
    if not s:
        return None
    try:
        return int(s)
    except ValueError:
        return s
