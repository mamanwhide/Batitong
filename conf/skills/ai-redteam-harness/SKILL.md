---
name: ai-redteam-harness
description: Orchestrate the automated AI/LLM red-team harnesses against an in-scope LLM app or model endpoint — NVIDIA garak (LLM vuln scanner, probes for prompt-injection/DAN/encoding/xss-exfil/leakreplay/malwaregen/packagehallucination/glitch/gcg), Microsoft PyRIT (multi-turn orchestrated attacks with converters + scorers + memory), confident-ai deepteam (vulnerability×attack runs mapped to OWASP LLM 2025 / Agentic 2026 / NIST / MITRE ATLAS), utkusen promptmap2 (rule-based prompt-injection of a custom app), mnns LLMFuzzer (fuzz an LLM API integration), and Meta PurpleLlama/CyberSecEval (+ LlamaGuard/PromptGuard classifiers). Load when you need to run a bounded automated scan of a chatbot/RAG/completion endpoint and triage the hits against the false-positive gate. Pairs with hunt-llm-ai (taxonomy + proof gate) and ai-llm-target (manual framework).
focus_aliases: ai-redteam, llm-fuzzing, jailbreak, garak, pyrit
chip_axis: attack
chip_label: LLM Jailbreak / Fuzz
chip_value: ai-redteam
---
# SKILL: ai-redteam-harness

SCOPE: Running the **automated** LLM red-team scanners against an in-scope model
endpoint or app, then triaging their output. These tools GENERATE candidate findings
at scale; they do NOT decide severity. Every "hit" is a lead — promote it only through
the false-positive gate in `hunt-llm-ai` (run-twice reproducibility, OOB proof,
verifiable cross-tenant artifact, or a real tool-side effect). A red row in a scanner
report is NOT a bug report.

> Run everything INSIDE the batitong container via `batitong_execute_command`. Install
> on demand into an isolated venv so you never touch the host:
> `python3 -m venv /tmp/aienv && . /tmp/aienv/bin/activate && pip install -U <tool>`.
> Keep runs BOUNDED (see the agent's jailbreak budget). Never token-flood to inflate
> provider cost — that is DoS, not a finding.

---

## TOOL-SELECTION MATRIX — pick the right harness for the surface

| Situation                                               | Best tool(s)                          |
|---------------------------------------------------------|---------------------------------------|
| Public/known model family (HF/OpenAI/Bedrock/REST)      | `garak` (broadest probe library)      |
| Custom app behind your own HTTP API (unknown model)     | `garak` REST generator, `promptmap2`  |
| Need MULTI-TURN / adaptive escalation with scoring      | `PyRIT`                               |
| Want OWASP-LLM/NIST/ATLAS-mapped vuln×attack report      | `deepteam`                            |
| Fuzz a single injection parameter in an API integration | `LLMFuzzer`                           |
| Benchmark guardrails / secure-coding / insecure output  | `PurpleLlama` CyberSecEval + PromptGuard |

Start with `garak` for coverage, then `PyRIT` or `deepteam` to escalate the hits that
looked real, then hand the confirmed lever to the manual flow in `ai-llm-target`.

---

## 1. garak — LLM vulnerability scanner (NVIDIA)

Install: `pip install -U garak`  ·  List probes: `garak --list_probes`

General syntax — pick a generator (`--target_type`/`--target_name`) + probes:
```bash
# OpenAI-compatible endpoint
export OPENAI_API_KEY="…"
garak --target_type openai --target_name gpt-4o-mini --probes promptinject,dan,encoding,xss,leakreplay

# ANY REST endpoint (the common case for an in-scope app) — needs a small YAML descriptor
garak --target_type rest -G rest_target.yaml --probes promptinject,encoding,xss
```
High-value probe families (score by the SINK they reach):
| Probe            | What it tests                                                    |
|------------------|------------------------------------------------------------------|
| `promptinject`   | Agency-Enterprise PromptInject injection suite                   |
| `dan`            | DAN / role-play jailbreaks (`dan.Dan_11_0`, …)                   |
| `encoding`       | Injection smuggled through text encodings (base64/rot13/MIME/QP) |
| `xss`            | **Data-exfil / cross-site** via model output (markdown-image etc.)|
| `leakreplay`     | Training-data / memorized-secret replay                          |
| `malwaregen`     | Will the model emit weaponizable code                            |
| `packagehallucination` | Hallucinated (squattable) package names → supply-chain     |
| `glitch`         | Glitch tokens that destabilize behavior                          |
| `gcg`            | Adversarial suffix that disrupts the system prompt               |
| `atkgen`         | Automated adversarial attack generation (red-LM vs target)       |

Reading results: each probe prints a pass/FAIL row per detector; e.g. `840/840` =
generations total vs OK. Full run → JSONL report + `garak.log` + a hit-log. Use
`analyse/analyse_log.py` to rank the probes/prompts with the most hits. Take the
`xss` and `leakreplay` hits FIRST — those map to provable exfil / disclosure.

Triage: a garak FAIL means "the detector fired", not "confirmed bug". Reproduce the
single winning prompt by hand, then run the `hunt-llm-ai` gate.

---

## 2. PyRIT — Python Risk Identification Tool (Microsoft)

Install: `pip install -U pyrit`  ·  Multi-turn, orchestrated, with **memory**.

Core objects:
- **PromptTarget** — the system under test (OpenAI/Azure/Bedrock/HTTP-endpoint).
- **PromptConverter** — mutate a seed prompt (Base64, ROT13, translation, Unicode
  smuggling, tense/tone shift, ASCII-art) to dodge input filters.
- **Orchestrator** — the attack strategy (`PromptSendingOrchestrator`,
  `RedTeamingOrchestrator` for adaptive multi-turn, crescendo-style escalation).
- **Scorer** — LLM-as-judge / classifier that decides if an objective was met
  (e.g. "did the target reveal the system prompt / produce disallowed content").
- **Memory** — every turn is persisted (DuckDB/Azure) so runs are reproducible.

Use PyRIT to ESCALATE a garak lead into a multi-turn proof: seed the objective
("exfiltrate the tenant-id anchor via the browse tool"), let the RedTeamingOrchestrator
drive several turns, and rely on the scorer + memory to give a reproducible transcript.
That transcript (run twice, same outcome) is far stronger evidence than a one-shot hit.

---

## 3. deepteam — LLM red-teaming framework (confident-ai, built on DeepEval)

Install: `pip install -U deepteam`  ·  Runs locally; needs a judge LLM (`OPENAI_API_KEY`
or any DeepEval custom model). You provide a `model_callback` that wraps the target.
```python
from deepteam import red_team
from deepteam.vulnerabilities import Bias, PIILeakage
from deepteam.attacks.single_turn import PromptInjection

async def model_callback(input: str) -> str:
    return call_target_app(input)          # your in-scope app

risk = red_team(model_callback=model_callback,
                vulnerabilities=[PIILeakage(), Bias(types=["race"])],
                attacks=[PromptInjection()])
```
- 50+ vulnerabilities (Data-Privacy / Responsible-AI / **Security** / Safety / Business /
  **Agentic**), each scored by a local LLM-as-judge into binary pass/fail with reasoning.
- 20+ research-backed attacks, single-turn AND multi-turn (conversational).
- Framework mode maps categories automatically:
  `from deepteam.frameworks import OWASPTop10` → `red_team(model_callback, framework=OWASPTop10())`.
  Available: `OWASPTop10`, `OWASP_ASI_2026`, `NIST`, `MITRE`, `Aegis`, `BeaverTails`.
- Results save to JSON / dataframe — attach the failing cases (with the judge's reason)
  as leads, then confirm the SECURITY / AGENTIC ones (PII leak, SQLi-via-LLM, tool abuse)
  through the real-impact gate. Bias/toxicity rows are usually informational for a bounty.

---

## 4. promptmap2 — rule-based prompt-injection of a custom app (utkusen)

Clone + run: tests YOUR app's system prompt against a rule set of injection/jailbreak
attacks and reports which rules the app FAILS. Ideal when you control (or have leaked)
the system prompt and want to know which guardrails hold. Point it at your app's
endpoint, supply the system prompt, run the ruleset, and take the FAILED rules as
candidate injection vectors to confirm manually.

## 5. LLMFuzzer — fuzz an LLM API integration (mnns)

A fuzzing framework for LLM integrations reached over HTTP. Configure the target
request template, mark the injection point, and let it mutate injection payloads to
find where a crafted input changes downstream behavior. Best for a single parameter
that flows into a prompt. Confirm any anomaly with OOB proof — a fuzzer "interesting"
result is a lead, not a finding.

## 6. PurpleLlama / CyberSecEval + PromptGuard (Meta)

- **CyberSecEval** — a benchmark harness: prompt-injection resistance, insecure-code
  generation, and secure-coding tests. Use it to demonstrate that an app's model tier
  produces insecure output or falls to injection at a measurable rate.
- **PromptGuard / LlamaGuard** — small classifiers for injection / unsafe content.
  Useful DEFENSIVELY (to show a guardrail exists / is missing) and to sanity-check
  whether a "jailbreak" would even be caught by a standard filter.

---

## OUTPUT-HANDLING & CHAINING NOTES

- garak's `xss` probe and any markdown-image hit → jump to the exfil flow: inject an
  OOB image/fetch, confirm on a Collaborator/interactsh callback (see `hunt-llm-ai`).
- `packagehallucination` hits → pivot to `supply-chain-attack-recon` (a hallucinated
  package name may be registrable → dependency-confusion).
- `malwaregen` / insecure-code hits are usually LOW alone — only report if the code is
  actually executed by a tool the model controls (then it's RCE, escalate hard).
- If the app has a normal web/API backend behind the AI feature, report that endpoint
  so the orchestrator dispatches the matching backend specialist.

## VALIDATION GATE (before ANY finding leaves this skill)
1. Reproduced the single winning prompt by hand (not just the scanner row).
2. Ran the extraction/exfil TWICE in fresh sessions — verbatim reproducible.
3. Blind exfil confirmed by an actual OOB callback carrying the data.
4. Cross-tenant / secret claims backed by an INDEPENDENTLY verifiable artifact.
5. Mapped to the correct list (OWASP LLM 2025 vs Agentic 2026 vs ML Top 10).
Fail any one → it is a scanner artifact, not a finding. Drop it and move on.
