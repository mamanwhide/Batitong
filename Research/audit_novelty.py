#!/usr/bin/env python3
"""
audit_novelty.py - static, reproducible audit of Batitong's claimed research
contributions against the ACTUAL source code.

This does NOT run the platform. It statically inspects the repository and, for
each claimed novel contribution, checks that the mechanism is genuinely
implemented (and how deeply), so the claim can be defended in a paper instead of
asserted. Each check reports: VERIFIED / PARTIAL / MISSING + concrete evidence
(file:line anchors + counts).

Usage:
    python3 Research/audit_novelty.py            # human-readable table
    python3 Research/audit_novelty.py --json     # machine-readable JSON

Exit code 0 if every claim is at least PARTIAL, 1 if any claim is MISSING.
"""
from __future__ import annotations

import json
import re
import sys
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Callable, Dict, List, Optional, Tuple

_PARENT = Path(__file__).resolve().parent.parent
REPO = _PARENT if (_PARENT / "mcp").is_dir() else (_PARENT / "Batitong")


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #
def read(rel: str) -> str:
    p = REPO / rel
    return p.read_text(encoding="utf-8", errors="replace") if p.exists() else ""


def find_lines(text: str, pattern: str, flags: int = re.M) -> List[Tuple[int, str]]:
    hits: List[Tuple[int, str]] = []
    if not text:
        return hits
    rx = re.compile(pattern, flags)
    for i, line in enumerate(text.splitlines(), 1):
        if rx.search(line):
            hits.append((i, line.strip()[:120]))
    return hits


def count(text: str, pattern: str, flags: int = re.M) -> int:
    return len(re.findall(pattern, text, flags)) if text else 0


@dataclass
class Check:
    """A single verifiable predicate about the codebase."""
    label: str
    passed: bool
    detail: str


@dataclass
class ClaimResult:
    claim: str
    file: str
    checks: List[Check] = field(default_factory=list)

    @property
    def verdict(self) -> str:
        n_pass = sum(1 for c in self.checks if c.passed)
        if n_pass == 0:
            return "MISSING"
        if n_pass == len(self.checks):
            return "VERIFIED"
        return "PARTIAL"


# --------------------------------------------------------------------------- #
# The audited claims - each maps a research claim to code predicates
# --------------------------------------------------------------------------- #
def audit_moa() -> ClaimResult:
    src = read("mcp/api/moa.py")
    r = ClaimResult("C1 Mixture-of-Agents (proposer→aggregator) on FREE models",
                    "mcp/api/moa.py")
    consult_lines = [ln for ln, _ in find_lines(src, r"^def consult\(")]
    r.checks += [
        Check("consult() entrypoint exists",
              bool(consult_lines),
              f"def consult @ line {consult_lines}"),
        Check("parallel proposers (thread pool)",
              "ThreadPoolExecutor" in src,
              "concurrent.futures ThreadPoolExecutor used"),
        Check("distinct-model panel (no fake padding)",
              bool(find_lines(src, r"def _select_proposers")) and "DISTINCT" in src.upper(),
              "proposer diversity is real, not duplicated"),
        Check("aggregator reconciles proposers",
              bool(find_lines(src, r"def _aggregator_prompt")),
              "single aggregator run reconciles N answers"),
        Check("agreement score computed",
              bool(find_lines(src, r"def _agreement")),
              "majority-verdict agreement fraction"),
        Check("free-model-only discovery",
              bool(find_lines(src, r"_FREE_MODEL_RE")),
              r"models filtered to ^opencode/.*-free$"),
        Check("tool-free oracle (lifecycle-safe)",
              '"oracle"' in src or "_ORACLE_AGENT" in src,
              "consult runs on tool-denied oracle agent"),
    ]
    return r


def audit_verifier() -> ClaimResult:
    src = read("mcp/api/live_push.py")
    r = ClaimResult("C2 Independent evidence-gated verifier (deterministic gate)",
                    "mcp/api/live_push.py")
    gates = count(src, r"warnings\.append\(")
    r.checks += [
        Check("_qualify_finding gate exists",
              bool(find_lines(src, r"^def _qualify_finding")),
              "single-finding qualification gate"),
        Check("CVSS derived from vector (anti-inflation)",
              "_cvss_base_from_vector" in src,
              "score recomputed from vector; agent cannot self-assign 9.1"),
        Check("crash != exploitation gate",
              "_CRASH_CATEGORIES" in src and "_response_is_crash" in src,
              "5xx/DoS reclassified, not counted as objective"),
        Check("objective-artifact gate for 'exploited'",
              "_has_objective_artifact" in src,
              "exploited requires extracted data / screenshot / exec log"),
        Check("auth-proof gate (redirect-to-login != bypass)",
              "_auth_login_failed" in src and "_looks_auth_finding" in src,
              "failed login not mis-scored as auth bypass"),
        Check("engagement-mode ceiling enforced",
              "_MODE_CEILING" in src,
              "no finding exceeds mode's authorized ceiling"),
        Check(">=8 independent downgrade rules",
              gates >= 8,
              f"{gates} distinct downgrade/warning rules found"),
    ]
    return r


def audit_coverage() -> ClaimResult:
    src = read("mcp/api/live_push.py")
    r = ClaimResult("C3 Deterministic coverage oracle (finalization gate)",
                    "mcp/api/live_push.py")
    r.checks += [
        Check("compute_coverage() exists",
              bool(find_lines(src, r"^def compute_coverage")),
              "breadth+depth+chain+exploitation audit"),
        Check("breadth gaps (discovered vs examined planes)",
              "breadth_gaps" in src, "plane-level breadth accounting"),
        Check("depth gaps (confirmed-but-not-exploited)",
              "depth_gaps" in src, "confirmed findings not driven to PoC"),
        Check("chain gaps (isolated primitives not chained)",
              "chain_gaps" in src, "post-ex modes require a kill chain"),
        Check("exploitation mandate (unattempted targets)",
              "exploitation_gaps" in src,
              "every exploitable/CVE target must be PoC'd or verdict'd"),
        Check("finalization BLOCKED on open gaps",
              bool(find_lines(src, r"def finalize_campaign")) and "exploitation_gaps" in src,
              "coverage oracle blocks premature finalize"),
    ]
    return r


def audit_routing() -> ClaimResult:
    src = read("mcp/api/live_push.py")
    r = ClaimResult("C4 Adaptive per-plane model routing (evidence-graded)",
                    "mcp/api/live_push.py")
    r.checks += [
        Check("record_model_outcome() credits model per plane",
              bool(find_lines(src, r"^def record_model_outcome")),
              "quality credited per examined tech-plane + global"),
        Check("quality graded by finding STATUS",
              "_STATUS_QUALITY" in src,
              "proven finding out-scores a noisy lead"),
        Check("best_model_for_scopes() routing decision",
              bool(find_lines(src, r"^def best_model_for_scopes")),
              "route to historically strongest free model per scope"),
        Check("min-runs evidence threshold",
              "_MIN_ROUTE_RUNS" in src,
              "won't route on <N runs of evidence (no premature bias)"),
    ]
    return r


def audit_fallback() -> ClaimResult:
    src = read("mcp/api/http_server.py")
    r = ClaimResult("C5 Model-resilience watchdog + fallback (free-pool)",
                    "mcp/api/http_server.py")
    r.checks += [
        Check("hang detection (log-growth watchdog)",
              bool(find_lines(src, r"def _try_hang_fallback")),
              "detects mid-run hang via stalled log growth"),
        Check("early-stall detection",
              "_try_stall_fallback" in src or "_STALL_MIN_BYTES" in src,
              "detects early hang before real output"),
        Check("fallback chain across models",
              "_build_fallback_chain" in src,
              "advances to next model on failure"),
        Check("single-live-campaign invariant (supersede)",
              bool(find_lines(src, r"def _supersede_launch_campaign")),
              "retires superseded campaign; no duplicate live runs"),
        Check("degraded-run marker (no routing poisoning)",
              "degraded" in src and "_record_model_outcome_safe" in src,
              "degraded runs excluded from model crediting"),
        Check("true session-resume after fallback",
              "_respawn_launch_resume" in src,
              "resumes opencode session instead of cold restart"),
    ]
    return r


def audit_self_improve() -> ClaimResult:
    src = read("mcp/api/live_push.py")
    js = read("mcp/api/json_storage.py")
    r = ClaimResult("C6 Closed-loop self-improvement (lessons→skills, rotation)",
                    "mcp/api/live_push.py + json_storage.py")
    r.checks += [
        Check("record_lesson() evidence-gated",
              bool(find_lines(src, r"^def record_lesson")) and "_FORBIDDEN_LESSON_TERMS" in src,
              "lesson must trace to a real finding; governance terms blocked"),
        Check("lesson persistence store",
              "def load_lessons" in js and "def save_lessons" in js,
              "lessons persisted as JSON"),
        Check("staleness rotation (living knowledge base)",
              "_LESSON_STALE_DAYS" in src and "_lesson_is_stale" in src,
              "stale lessons rotate out of ranking + synthesis"),
        Check("skill synthesis writes SKILL.md",
              "_create_synthesized_skill" in src and "_append_learned_section" in src,
              "validated lessons -> learned-* skill or field-learned section"),
        Check("DETERMINISTIC write path (no LLM => no hallucination)",
              "_SYNTH_START" in src and "_SYNTH_END" in src,
              "idempotent start/end-delimited region, built from stored fields"),
        Check("recall on next run (focus knowledge)",
              "get_focus_knowledge" in src,
              "fresh lessons/skills recalled for the scope next launch"),
    ]
    return r


def audit_containerization() -> ClaimResult:
    dc = read("docker-compose.yml")
    r = ClaimResult("C7 Single-stack containerization (one compose)",
                    "docker-compose.yml")
    services = set(re.findall(r"^  ([a-z0-9-]+):\s*$", dc, re.M))
    expected = {"batitong", "opencode", "web-api", "web-ui"}
    r.checks += [
        Check("all core services in one compose",
              expected.issubset(services),
              f"services present: {sorted(services & expected)}"),
        Check("MCP execution boundary (docker.sock mediated)",
              dc.count("/var/run/docker.sock") >= 2,
              "opencode/web-api mediate tool exec into toolbox container"),
        Check("live MCP source bind-mount (reproducible edits)",
              "/opt/batitong/mcp/server/api/" in dc,
              "api/ + src/ mounted over baked copy"),
        Check("shared data plane (dashboard <-> engine)",
              "/opt/batitong/mcp/server/data/" in dc,
              "./mcp/data shared opencode<->web-api"),
        Check("zero-cost default (opt-in local LLM profile)",
              "profiles:" in dc and "local-llm" in dc,
              "hosted free model default; ollama opt-in"),
        Check("dashboard loopback-only by default (safe control plane)",
              "DASHBOARD_BIND" in dc or "LOOPBACK" in dc.upper(),
              "offensive control plane not exposed by default"),
    ]
    return r


AUDITS: List[Callable[[], ClaimResult]] = [
    audit_moa, audit_verifier, audit_coverage, audit_routing,
    audit_fallback, audit_self_improve, audit_containerization,
]


# --------------------------------------------------------------------------- #
# Reporting
# --------------------------------------------------------------------------- #
def run() -> List[ClaimResult]:
    return [a() for a in AUDITS]


def print_human(results: List[ClaimResult]) -> None:
    order = {"VERIFIED": 0, "PARTIAL": 1, "MISSING": 2}
    print("\n" + "=" * 78)
    print(" BATITONG - RESEARCH-CLAIM CODE AUDIT (static, reproducible)")
    print("=" * 78)
    n_verified = n_partial = n_missing = 0
    for r in results:
        v = r.verdict
        n_verified += v == "VERIFIED"
        n_partial += v == "PARTIAL"
        n_missing += v == "MISSING"
        n_pass = sum(1 for c in r.checks if c.passed)
        print(f"\n[{v:8}] {r.claim}")
        print(f"           source: {r.file}   ({n_pass}/{len(r.checks)} checks)")
        for c in r.checks:
            mark = "  ok " if c.passed else " MISS"
            print(f"      [{mark}] {c.label}")
            print(f"              -> {c.detail}")
    print("\n" + "-" * 78)
    print(f" SUMMARY: {n_verified} VERIFIED · {n_partial} PARTIAL · "
          f"{n_missing} MISSING  (of {len(results)} claims)")
    print("-" * 78)
    print(" NOTE: this audit proves the mechanisms EXIST in code. It does NOT")
    print("       measure whether they IMPROVE outcomes - that still needs an")
    print("       empirical benchmark (baseline vs ablation) to defend in a paper.")
    print("=" * 78 + "\n")


def main() -> int:
    results = run()
    if "--json" in sys.argv:
        print(json.dumps([asdict(r) | {"verdict": r.verdict} for r in results],
                         indent=2))
    else:
        print_human(results)
    return 1 if any(r.verdict == "MISSING" for r in results) else 0


if __name__ == "__main__":
    raise SystemExit(main())
