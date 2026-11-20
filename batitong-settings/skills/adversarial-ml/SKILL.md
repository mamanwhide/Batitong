---
name: adversarial-ml
description: Attack the ML supply chain and classic ML models — the highest-impact, most-overlooked slice of AI security. Model-load RCE (loading an untrusted model runs code) via Python pickle opcodes (torch.load / joblib / numpy allow_pickle), Keras Lambda layers, TensorFlow SavedModel, and hallucinated/corrupted packages — scanned with fickling, modelscan, picklescan. Classic adversarial ML with Trusted-AI ART (evasion FGSM/PGD/C&W/DeepFool, data poisoning, model extraction/stealing, membership & attribute inference, model inversion) and QData TextAttack (NLP adversarial examples — TextFooler/BAE/PWWS/DeepWordBug). Plus AI-assisted KYC / liveness bypass (deepfake + virtual-camera injection) and covert payload delivery via AI steganography. Maps to OWASP Machine Learning Security Top 10, MITRE ATLAS, Google SAIF. Load when a model artifact (.pkl/.pt/.bin/.h5/.keras) or an ML classifier/serving endpoint is in scope. Pairs with hunt-deserialization and hunt-rce.
focus_aliases: adversarial-ml, ml-model, model-rce, modelscan
chip_axis: tech
chip_label: Adversarial ML / Model
chip_value: adversarial-ml
chip_surfaces: web, api
---
# SKILL: adversarial-ml

SCOPE: The ML layer BELOW the prompt — model files, training/inference services, and
classifiers. The crown jewel here is **model-load RCE**: developers and companies
routinely download models from the internet, and merely LOADING one can execute
arbitrary code (HackTricks "AI Models RCE"). That is a direct, provable RCE — treat it
as Critical, not as an "AI curiosity". Adversarial-example attacks (evasion, extraction,
inference) matter when a classifier gates something valuable (fraud, KYC, moderation).

> Run tooling INSIDE the batitong container via `batitong_execute_command` (venv install).
> Model-load RCE is PROVEN with a BENIGN marker only — a unique file write or a DNS/HTTP
> callback. NEVER ship a destructive or persistent payload. In-scope artifacts under
> /uploads/<id>/<file> are already on disk — scan that exact path.

---

## 1. MODEL-LOAD RCE — the direct win (scan BEFORE you ever load)

Most serialized-model formats embed executable code. **Statically scan first; never load
an untrusted model in a privileged context.**

| Format / loader | Why it runs code | Scanner |
|-----------------|------------------|---------|
| `pickle` / `.pkl` / `joblib` | `__reduce__` opcode calls arbitrary callables on load | `fickling`, `picklescan`, `modelscan` |
| PyTorch `.pt`/`.pth` (`torch.load`) | uses pickle under the hood (pre-`weights_only`) | `fickling`, `modelscan` |
| NumPy `.npy` with `allow_pickle=True` | pickle path | `modelscan` |
| Keras `.h5`/`.keras` **Lambda layer** | Lambda deserializes arbitrary Python | `modelscan` |
| TensorFlow SavedModel | can carry ops / custom code | `modelscan` |
| **safetensors**, GGUF | data-only → SAFE by design (prefer these) | n/a |

Static scan (do this first, always):
```bash
pip install fickling modelscan picklescan
fickling --check-safety model.pkl          # flags dangerous pickle opcodes
python -m picklescan --path model.pkl
modelscan -p ./model_dir_or_file           # multi-format (pickle/keras/tf/pytorch)
```
Craft a BENIGN proof-of-loadability payload (only if a load path is reachable and in
scope) — e.g. a pickle whose `__reduce__` does `os.system` of a unique DNS lookup or
writes `/tmp/<uuid>`. Confirm on the callback / the file. That callback IS the finding.
Real-world reach: model uploaded to a "try your model" endpoint, a HF repo the app
`from_pretrained`s, a `torch.load(user_file)` in a pipeline, a CI job that loads a cached
model. Report the reachable LOAD site, mirroring `hunt-deserialization` discipline.

Supply-chain adjacency: `garak`'s `packagehallucination` hits and requirements pinned to
non-existent packages → registrable → dependency-confusion RCE (`supply-chain-attack-recon`).

---

## 2. ART — Adversarial Robustness Toolbox (Trusted-AI)

`pip install adversarial-robustness-toolbox` — the reference library for attacks on ML
models (images, tabular, audio, NLP). Wrap the target model/endpoint in an ART estimator,
then run the attack class. Use when a classifier gates something worth bypassing.

| Attack family | ART classes | Impact when the classifier gates value |
|---------------|-------------|-----------------------------------------|
| **Evasion** | `FastGradientMethod`, `ProjectedGradientDescent`, `CarliniL2Method`, `DeepFool`, `HopSkipJump` (black-box) | Bypass fraud/KYC/moderation/malware classifier |
| **Poisoning** | `PoisoningAttackBackdoor`, clean-label | Implant a backdoor trigger during training |
| **Extraction / stealing** | `CopycatCNN`, `KnockoffNets` | Clone a paid/proprietary model via its API |
| **Inference** | `MembershipInferenceBlackBox`, attribute inference, `MIFace` (model inversion) | Prove a record was in training data (privacy) / reconstruct inputs |

Black-box note: `HopSkipJump` and the extraction/membership attacks work through a
query-only API — the realistic bug-bounty scenario. Bound your query volume (anti-DoS)
and report the CONCRETE impact (evaded decision, stolen model fidelity %, verified
membership), never "the score moved a bit".

---

## 3. TextAttack — NLP adversarial examples (QData)

`pip install textattack` — adversarial examples against text classifiers (sentiment,
toxicity, spam, content moderation) via named recipes:
```bash
textattack attack --recipe textfooler --model bert-base-uncased-sst2 --num-examples 20
```
Recipes: `textfooler`, `bae`, `pwws`, `deepwordbug`, `hotflip`, `pruthi`. Use to prove a
moderation/spam/abuse classifier can be evaded by semantically-preserving perturbations
(word swaps, homoglyphs, char edits). Also does data augmentation & adversarial training
(defense context). Impact = the harmful/abusive input the model now passes.

---

## 4. AI-ASSISTED KYC / LIVENESS BYPASS (HackTricks: KYC-Bypass-Using-AI)

Where the target uses face-match / age / liveness checks: generative video + **virtual-
camera injection** + camera-API manipulation can defeat weak liveness. This is offensive
recon/PoC ONLY on explicitly authorized targets — demonstrate the injected feed reaching
the verification flow, do NOT use real persons' identities. Report as an authentication /
business-logic bypass with the liveness vendor and the injection vector named.

## 5. COVERT PAYLOAD DELIVERY — AI STEGANOGRAPHY

Hide instructions/payloads in a carrier the model later decodes — images with encoded
text, zero-width / Unicode-Tag smuggling in documents, stego in uploaded media
(`sarabcraft`-style). This is the DELIVERY mechanism for the indirect-injection and
tool-poisoning attacks in `hunt-llm-ai` / `mcp-security`: the payload rides an innocuous
file into the model's context. Confirm the model actually decoded+acted (OOB), not that
the carrier merely contains hidden bytes.

## 6. DEFENSIVE AWARENESS (recognize, don't attack)

If the target already runs guardrails/hardening — LlamaGuard/PromptGuard, `ai-protector`,
an LLM-security gateway (e.g. `LLMVault`-style training/guard platform) — factor that into
severity: a filtered injection that still lands is MORE notable; a "jailbreak" a standard
classifier would catch is weaker. Never attack the customer's own defense infra as if it
were the target.

---

## ORIENTATION — map every finding correctly
- **OWASP Machine Learning Security Top 10**: ML01 Input Manipulation (evasion), ML02
  Data Poisoning, ML03 Model Inversion, ML04 Membership Inference, ML05 Model Theft,
  ML06 AI Supply-Chain (corrupted packages/models), ML08 Model Skewing, ML10 Model Poisoning.
- **MITRE ATLAS** for the TTP chain; **Google SAIF** for the risk framing.
- Model-load RCE is reported as RCE (CWE-502 Deserialization) — cite ML06 + the load site.

## VALIDATION GATE
1. Model-load RCE: benign marker fired (unique file write / DNS callback) from a
   REACHABLE, in-scope load path — not just "the scanner flagged opcodes".
2. Evasion/extraction/inference: concrete impact demonstrated (decision bypassed, model
   cloned to X% agreement, membership independently verifiable) — not a moved score.
3. Query-based attacks respected the anti-DoS budget (no endpoint flooding).
4. Mapped to OWASP ML Top 10 + ATLAS, correct code per finding.
Fail any → lead only. Drop and move on.
