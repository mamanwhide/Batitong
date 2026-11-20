#!/usr/bin/env python3
"""
Orchestrator source-of-truth build system  (Step 3 of ARCHITECTURE-PLAN.md)
===========================================================================

!!! STALE (2026-08-29) — DO NOT `assemble`/`extract` without re-anchoring !!!
The 3 orchestrators have DIVERGED outside the 5 {{MARKER}} regions (runtime-only edits
that were never backported here: PATHS flag, gws/openshift DOMAIN map, per-endpoint
depth, under-claiming rules). conf/agents/{pentest,redteam,bugbounty}.md are now the
HAND-MAINTAINED authoritative + baked source; `assemble`/`extract` would REVERT them
and are GUARDED OFF in main() (pass --force only AFTER re-establishing the anchors).
`verify` stays safe (read-only).

The three orchestrator agents (pentest / redteam / bugbounty) are ~95% identical:
the shared ~2200-line lifecycle/phase skeleton was maintained in TRIPLICATE, so every
governance fix had to be applied three times. This tool eliminates that duplication
WITHOUT collapsing the deliberate mode separation at runtime (pentest's low-noise
throttle must never govern redteam/bugbounty — a documented requirement).

Model:
  orchestrator-core.md   -> the shared skeleton, ONCE, with {{MARKERS}} at the exactly
                            5 places the modes differ.
  mode-<mode>.frag       -> that mode's delta for each of the 5 regions ONLY
                            (frontmatter, FOCUS, NOISE, RoE block, STEP C.5 wording).

  assemble(mode) = core with each {{MARKER}} replaced by the mode fragment's region.

Runtime stays THREE real files (conf/agents/{pentest,redteam,bugbounty}.md), so the
launcher's `--agent <mode>` routing, opencode.json, web-api and the UI are all
unchanged. MODE selection remains deterministic (the loaded file IS the mode).

Correctness is PROVABLE: `extract` asserts the skeleton is byte-identical across all
three modes (so no mode-specific content is missed), and `assemble` regenerates the
three files byte-identical to the originals (zero behavior change).

Maintenance from now on:
  * shared change  -> edit orchestrator-core.md
  * mode-only change -> edit the relevant mode-<mode>.frag region
  then:  python3 build.py assemble   (regenerates the 3 files)
         and sync to runtime.

Usage:
  python3 build.py extract    # one-time: derive core + fragments from current 3 files
  python3 build.py assemble   # regenerate the 3 files from core + fragments
  python3 build.py verify     # assemble in-memory and diff against current 3 files
"""
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
AGENTS = os.path.normpath(os.path.join(HERE, "..", "agents"))
MODES = ["pentest", "redteam", "bugbounty"]

# The 5 regions where the modes differ. Each is sliced by anchors and replaced by a
# {{NAME}} marker in the core. ORDER is the on-disk order (used only for readability).
REGION_ORDER = ["FRONTMATTER", "FOCUS", "NOISE", "ROE", "STEPC5"]
DELIM = "#===REGION:%s===#\n"
DELIM_RE = re.compile(r"^#===REGION:(\w+)===#\n", re.M)


def _agent_path(mode):
    return os.path.join(AGENTS, f"{mode}.md")


def _find_regions(text):
    """Return [(name, start, end)] char slices of the 5 mode-specific regions."""
    regions = []

    m = re.match(r"---\n.*?\n---\n", text, re.S)
    assert m, "frontmatter not found"
    regions.append(("FRONTMATTER", m.start(), m.end()))

    def span(name, start_re, end_re, end_inclusive=False):
        s = re.search(start_re, text, re.M)
        e = re.search(end_re, text, re.M)
        assert s and e, f"{name}: anchor not found (start={bool(s)} end={bool(e)})"
        end = e.end() if end_inclusive else e.start()
        assert s.start() < end, f"{name}: empty/negative span"
        regions.append((name, s.start(), end))

    span("FOCUS", r"^FOCUS=<free-text>", r"^CREDS=")
    span("NOISE", r"^NOISE=<stealth\|low\|moderate>", r"^SEVERITY=")
    span("ROE", r"^<strict_constraints>\n", r"^</strict_constraints>\n", end_inclusive=True)
    span("STEPC5", r"^STEP C\.5 — INDEPENDENT VERIFICATION GATE", r"^STEP D — at the very end, finalize")

    regions.sort(key=lambda r: r[1])
    for i in range(1, len(regions)):
        assert regions[i][1] >= regions[i - 1][2], (
            f"regions overlap: {regions[i-1][0]} and {regions[i][0]}")
    return regions


def _split(text):
    """Return (core_with_markers, {region_name: slice_text})."""
    regions = _find_regions(text)
    out, frags, prev = [], {}, 0
    for name, s, e in regions:
        out.append(text[prev:s])
        out.append("{{%s}}" % name)
        frags[name] = text[s:e]
        prev = e
    out.append(text[prev:])
    return "".join(out), frags


def _read(mode):
    with open(_agent_path(mode), encoding="utf-8") as fh:
        return fh.read()


def _write_fragment(mode, frags):
    parts = []
    for name in REGION_ORDER:
        parts.append(DELIM % name)
        parts.append(frags[name])
    with open(os.path.join(HERE, f"mode-{mode}.frag"), "w", encoding="utf-8") as fh:
        fh.write("".join(parts))


def _read_fragment(mode):
    with open(os.path.join(HERE, f"mode-{mode}.frag"), encoding="utf-8") as fh:
        raw = fh.read()
    frags, matches = {}, list(DELIM_RE.finditer(raw))
    assert matches, f"mode-{mode}.frag: no region delimiters"
    for i, mt in enumerate(matches):
        name = mt.group(1)
        start = mt.end()
        end = matches[i + 1].start() if i + 1 < len(matches) else len(raw)
        frags[name] = raw[start:end]
    return frags


def _assemble_text(mode):
    with open(os.path.join(HERE, "orchestrator-core.md"), encoding="utf-8") as fh:
        core = fh.read()
    frags = _read_fragment(mode)
    for name in REGION_ORDER:
        marker = "{{%s}}" % name
        assert marker in core, f"{mode}: core is missing marker {marker}"
        core = core.replace(marker, frags[name], 1)
    # NOTE: legitimate {{TARGET}} / {{VARS}} placeholders may remain in the prompt —
    # only OUR 5 region markers must be resolved (asserted above), nothing else.
    return core


def cmd_extract():
    cores = {}
    for mode in MODES:
        core, frags = _split(_read(mode))
        cores[mode] = core
        _write_fragment(mode, frags)
    ref = cores["pentest"]
    for mode in MODES:
        if cores[mode] != ref:
            # locate first difference for a helpful message
            a, b = ref, cores[mode]
            i = next((k for k in range(min(len(a), len(b))) if a[k] != b[k]), min(len(a), len(b)))
            raise SystemExit(
                f"FAIL: shared skeleton differs (pentest vs {mode}) at char {i}:\n"
                f"  pentest: ...{a[max(0,i-60):i+60]!r}...\n"
                f"  {mode}: ...{b[max(0,i-60):i+60]!r}...\n"
                "Some mode-specific content is OUTSIDE the 5 regions — adjust anchors.")
    with open(os.path.join(HERE, "orchestrator-core.md"), "w", encoding="utf-8") as fh:
        fh.write(ref)
    print("extract OK: shared skeleton is byte-identical across all 3 modes.")
    print(f"  wrote orchestrator-core.md ({len(ref.splitlines())} lines) + 3 mode-*.frag")


def cmd_verify(write=False):
    ok = True
    for mode in MODES:
        got = _assemble_text(mode)
        want = _read(mode)
        if got == want:
            print(f"verify {mode}: byte-identical to current file.")
        else:
            ok = False
            print(f"verify {mode}: DIFFERS from current file (assemble would change it).")
        if write:
            with open(_agent_path(mode), "w", encoding="utf-8") as fh:
                fh.write(got)
            print(f"  wrote {_agent_path(mode)}")
    if not ok and not write:
        raise SystemExit("verify FAILED — do not sync.")


def main():
    cmd = sys.argv[1] if len(sys.argv) > 1 else "verify"
    force = "--force" in sys.argv[2:]
    if cmd in ("assemble", "extract") and not force:
        raise SystemExit(
            "REFUSED: build.py is STALE (2026-08-29). The 3 orchestrators diverged "
            "OUTSIDE the 5 {{MARKER}} regions (runtime edits: PATHS, gws/openshift map, "
            "per-endpoint depth), so the shared-skeleton invariant no longer holds and "
            "assemble/extract would REVERT the newer conf/agents/*.md (now hand-maintained "
            "AUTHORITATIVE + baked). Re-establish the region anchors first, or pass --force.")
    if cmd == "extract":
        cmd_extract()
    elif cmd == "assemble":
        cmd_verify(write=True)
    elif cmd == "verify":
        cmd_verify(write=False)
    else:
        raise SystemExit(__doc__)


if __name__ == "__main__":
    main()
