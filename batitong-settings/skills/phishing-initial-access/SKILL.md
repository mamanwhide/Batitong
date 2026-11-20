---
name: phishing-initial-access
description: AUTHORIZED red-team social-engineering & initial-access methodology — engagement authorization/RoE gating, pretext & target selection (from OSINT), infrastructure (look-alike domains, categorization, TLS, mail auth SPF/DKIM/DMARC alignment, redirectors), delivery vectors overview (credential-harvest portals, MFA-relay/AiTM proxies, attachment/link lures, QR/quishing, vishing/smishing, watering-hole), payload staging concepts (macro-less Office, LNK/HTA/ISO/IMG/OneNote container awareness, HTML smuggling) at a DETECTION-AWARE methodology level, landing-page cloning, click/submit tracking, and blue-team evasion vs. detection tradecraft. Tooling reference: gophish, evilginx2/evilnginx, Modlishka, Muraena, GoPhish+Evilginx MFA-phishing, King Phisher, SET, o365/M365 device-code phishing. Use ONLY on engagements with signed authorization for social engineering; pairs with osint-methodology (recon), okta-attack/m365-entra-attack (identity), and post-exploitation (after foothold).
sources: red-team-methodology, HackTricks, MITRE-ATTACK
report_count: 0
---

## AUTHORIZATION GATE (do this first — non-negotiable)
Phishing/social engineering touches REAL humans. Before any infra or lure:
1. Confirm a SIGNED scope that explicitly authorizes social engineering, names allowed vectors (email/SMS/voice/physical), the target user population, the window, and impact limits (no real data destruction, no lateral beyond agreed depth).
2. Agree a de-conflict/abort channel with the client blue team/POC. Log everything for the report.
3. If authorization is absent or ambiguous → STOP and request it. Never phish out of scope, never target personal/third-party accounts. This skill is methodology for authorized assessment, not a spam/fraud toolkit.

## Phase 1 — Target & pretext (from OSINT)
Use `osint-methodology` output: org chart, email format, tech stack (M365/Okta/Google), helpdesk/HR processes, current events (migrations, benefits enrollment, invoice cycles). Build a plausible, low-suspicion pretext tied to a real process. Segment targets (finance for BEC-style, IT for MFA-reset, all-staff for broad credential harvest) per scope.

## Phase 2 — Infrastructure (deliverability + trust)
- **Domain**: aged/categorized look-alike or unrelated-but-trustworthy; avoid obvious typos if detection realism matters. Set up A/MX and a clean web front.
- **Mail auth**: publish SPF + DKIM + DMARC so mail from your sending domain ALIGNS and lands in inbox; warm the domain/IP. (Also: assess the CLIENT's inbound posture — weak DMARC on the target's domain is itself a finding and enables spoofing.)
- **TLS + redirectors**: valid cert; use a redirector/CDN in front of the phishing server; filter by target IP/UA/geo and serve benign content to scanners/sandboxes.
- **Isolation**: keep phishing infra separate from C2; rotate on burn.

## Phase 3 — Vector selection (methodology overview)
- **Credential harvesting portal**: clone the target's real SSO/login (gophish landing) → capture submitted creds. Detection-aware but NON-persistent (no malware).
- **MFA-relay / AiTM (adversary-in-the-middle)**: reverse-proxy the real IdP with **evilginx2 / Modlishka / Muraena** to capture the live session token AND the second factor → defeats app-based MFA. Chain to `m365-entra-attack` / `okta-attack`. This is the highest-value modern vector; phishing-resistant FIDO2/passkeys defeat it (report that as the remediation).
- **Device-code / OAuth consent phishing** (M365/Google): trick the user into approving a device code or a malicious OAuth app → token without a password. See `m365-entra-attack`.
- **Attachment/link lures**: modern payload-delivery containers (LNK/HTA/ISO/IMG/OneNote/HTML-smuggling) — understand them at a detection/methodology level to test email-gateway and EDR efficacy; execution/C2 belongs to `post-exploitation` under scope.
- **Quishing (QR)**, **smishing/vishing** where scope allows.

## Phase 4 — Delivery, tracking, measurement
- Use **gophish**/King Phisher to send, track opens/clicks/submits, and manage campaigns with per-target tokens. Throttle to look human; monitor the abort channel.
- Metrics for the report: sent → opened → clicked → submitted/consented → (with scope) foothold. This measures human risk and control efficacy, not "gotcha".

## Phase 5 — Post-capture (within scope)
- Captured session token/creds → validate against the IdP (`m365-entra-attack`/`okta-attack`), respecting MFA/Conditional-Access reality. Escalate only to the agreed depth.
- Hand persistence/lateral to `post-exploitation`; keep OPSEC per `opsec-stealth`.

## Deliverable & ethics
Report: pretext, infra, per-stage metrics, which controls failed (DMARC, MFA type, user reporting rate, EDR/mail-gateway detection) and concrete fixes (FIDO2/passkeys, DMARC enforcement, phishing-resistant MFA, user training, attachment sandboxing). Redact captured credentials/PII per `evidence-hygiene`. Decommission infra and invalidate captured tokens after the engagement.

## References
- MITRE ATT&CK: Phishing (T1566), AiTM (T1557), Steal Web Session Cookie (T1539), OAuth consent (T1528).
- Tooling: gophish, evilginx2, Modlishka, Muraena, King Phisher, SET. HackTricks: phishing-methodology, phishing-documents.
