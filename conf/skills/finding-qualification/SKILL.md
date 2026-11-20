---
name: finding-qualification
description: Determine STATUS, SEVERITY, CVSS, and reportability before writing any report. Load at the end of every finding to ensure consistent quality and avoid false positives.
---
# SKILL: finding-qualification
SCOPE: Determine STATUS, SEVERITY, CVSS, and reportability before writing any report.
       Load at the end of EVERY finding to ensure consistent quality.

---
## 7-QUESTION GATE (answer ALL — one NO = kill or downgrade)

1. Is this REAL (not theoretical)?
   → Have I executed it? If blind/OOB: have I received a callback?

2. Is this IN SCOPE?
   → Check TARGET / TARGETS / OUT flags. ASN/IP/domain in scope?

3. Is the IMPACT demonstrated, not guessed?
   → Shell obtained? Data extracted? Session hijacked? Credentials valid?

4. Is this NOT a known informational / always-rejected class?
   → See ALWAYS-REJECTED list below. One match = do not report.

5. Is this REPRODUCIBLE with the same steps?
   → Run it again. Capture fresh output.

6. Would a REASONABLE SECURITY ENGINEER consider this a finding?
   → Not best-practice noise, not missing security header alone.

7. Is the EVIDENCE clean and sanitized?
   → No real user PII. Own test account used. Cookies redacted.

All 7 YES → proceed to STATUS assignment.

---
## STATUS ASSIGNMENT — FINDING LIFECYCLE (5 stages)

The dashboard uses a tiered lifecycle. You state a CLAIMED status; the server
runs an Exploitation-Verification Gate and may DOWNGRADE it. Assign the LOWEST
stage the evidence actually supports.

  suspected      A lead / signal only. No proven impact yet.
                 e.g. time-delay SQLi with no data extracted; an OOB callback
                 you cannot attribute to the server; a version-based CVE guess.
                 → Severity ALWAYS ≤ LOW (CVSS ≤ 3.9).

  confirmed      Impact PROVEN with objective evidence, but you stopped short of
                 achieving the attacker objective (ethical/scoped boundary).
                 MANDATORY: raw_request + raw_response, OR
                            evidence_commands + evidence_logs.
                 e.g. RCE payload returned command output but no interactive
                 shell taken; DA creds proven valid but DCSync not run.

  exploited      The attacker OBJECTIVE was achieved. MANDATORY objective
                 artifact (extracted_data / screenshot):
                   - a valid session/token obtained (redacted), OR
                   - data actually READ (row counts, file listing, DB name), OR
                   - a command executed (whoami/id output).
                 Getting a session on test account B, reading canary data,
                 executing a command = exploited.

  post_exploited Privilege escalation / lateral movement / collection AFTER
                 initial access. RED-TEAM MODE ONLY.

  cleaned_up     Post-exploitation artifacts removed / rollback done, audit
                 logged. RED-TEAM MODE ONLY. Terminal stage of a red-team chain.

---
## VERIFICATION GATE — MANDATORY (crash ≠ exploitation)

  1. A CRASH IS NOT AN EXPLOIT.
     A 500 / 503 / timeout / stack trace / WAF block is NOT "exploited" and NOT
     "authentication bypass". If your only evidence is an error or crash:
        - Information leaked in the error → category = "error_based_confirmation",
          status = confirmed, severity scored on the DISCLOSURE only.
        - Availability impact (service down) → category = "dos_signal",
          status = confirmed, severity scored on the AVAILABILITY only.
     Do NOT claim the attacker objective (auth bypass, data read) unless it was
     actually achieved. Example: NoSQL `{"$ne":""}` returning 503 is a dos_signal,
     NOT an authentication bypass — you never obtained a session.

  2. EVIDENCE IS MANDATORY for status ≥ confirmed.
     If raw_request/raw_response (or commands+logs) are empty → the server
     downgrades to suspected. "Evidence derived from metadata" is noise.

  3. OBJECTIVE ARTIFACT is mandatory for "exploited".
     No obtained token / row count / file listing / command output / headless
     screenshot → the server downgrades exploited to confirmed.

  4. ENGAGEMENT-MODE CEILING.
     - MODE=pentest / bugbounty → ceiling is "exploited". Stop at safe proof.
       post_exploited/cleaned_up are capped to exploited.
     - MODE=redteam → ceiling is "cleaned_up". post-exploitation authorized
       under RoE (canary data only, cleanup + audit log required).

  ⚠ Before writing confirmed/exploited — adversarially challenge yourself:
  - Is this just an open port / banner? → suspected
  - Did I only see a different response, not extracted data? → confirmed at most
  - Did the OOB callback come from my own browser (not server)? → NOT SSRF
  - Did I get a 500/503 and call it "bypass"? → dos_signal/error_based, confirmed

  JWT-SPECIFIC RULE:
  - JWT weak/unrotated secret but NOT cracked → suspected (CVSS ≤ 3.9)
  - JWT alg:none accepted (token forged + accepted) → exploited if it grants a
    session, else confirmed
  - JWT RS256→HS256 confusion working + forged token accepted → exploited
  - "HS256 in use" alone → INFO

  REMEDIATION MANDATE:
  Every pushed finding MUST have a non-empty remediation field.
  Minimum: one specific developer action (e.g. "Require auth on /api/users/:id").

  ATTACK-CHAIN MANDATE:
  When findings compound (weak password → JWT → /api/admin dump → stored XSS →
  steal another admin's session), push them with a shared chain_id / chain_name
  and incrementing chain_step so the report shows the end-to-end kill chain and
  compounding impact instead of isolated findings.

---
## SEVERITY MATRIX

  | Severity | CVSS Range | Impact Example                                          |
  |----------|------------|---------------------------------------------------------|
  | CRITICAL | 9.0–10.0   | RCE as root/SYSTEM, DA, cloud takeover, SQLi with dump  |
  | HIGH     | 7.0–8.9    | Auth bypass → admin, stored XSS admin, SSRF IMDS        |
  | MEDIUM   | 4.0–6.9    | Reflected XSS, IDOR (read only), weak auth, DoS          |
  | LOW      | 0.1–3.9    | Missing headers, best-practice gaps, UNCONFIRMED leads   |
  | INFO     | 0.0        | Theoretical, no impact, out-of-scope indicator           |

---
## ALWAYS-REJECTED (DO NOT REPORT)

  - Missing security headers alone (CSP, HSTS, X-Frame-Options) — no bypass
  - Clickjacking without sensitive action (login page only)
  - Self-XSS (only triggers from own account, no escalation path)
  - Brute-force "possibility" without demonstrated lack of rate limiting (< 11 attempts)
  - CSRF on logout only
  - Username/email enumeration without PII exposure or ATO chain
  - Open port / service banner as the entire finding
  - SSL/TLS version < best-practice but not exploitable in context
  - SPF/DMARC/DKIM without email delivery proof

---
## CONDITIONALLY VALID (requires chain to elevate)

  | Finding                 | Requires to be reportable               | Severity |
  |-------------------------|-----------------------------------------|----------|
  | Open Redirect           | + OAuth token theft / phishing chain    | Med–High |
  | SSRF (blind OOB only)   | + Internal port access or IMDS          | Med      |
  | Self-XSS                | + Social engineering or CSRF chain      | Low–Med  |
  | Rate limit missing      | + ATO path demonstrated                 | High     |
  | Clickjacking            | + Sensitive action possible             | Low–Med  |
  | Info disclosure         | + Used in exploit chain                 | varies   |

---
## CVSS 3.1 QUICK SCORING

  AV: Network(N) / Adjacent(A) / Local(L) / Physical(P)
  AC: Low(L) / High(H)
  PR: None(N) / Low(L) / High(H)
  UI: None(N) / Required(R)
  S:  Unchanged(U) / Changed(C)
  C/I/A: None(N) / Low(L) / High(H)

  Common patterns:
    Unauthenticated RCE:      AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H = 9.8
    Auth SQLi with dump:      AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H = 8.8
    Stored XSS (admin):       AV:N/AC:L/PR:L/UI:R/S:C/C:H/I:H/A:N = 8.7
    IDOR (sensitive read):    AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N = 6.5
    Reflected XSS (low):      AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N = 6.1

---
## REPORT TITLE FORMULA

  [SEVERITY] [LOCATION/ENDPOINT] — [VULNERABILITY CLASS] → [IMPACT]
  
  Examples:
  "CRITICAL: /api/users — IDOR → Full account takeover of any user"
  "HIGH: /forgot-password — Host Header Injection → Password reset token theft"
  "MEDIUM: /api/search?q= — Reflected XSS → Session cookie theft"

---
## PRE-SUBMIT CHECKLIST

  [ ] Screenshot/output captured
  [ ] Real credentials not shown (redacted)
  [ ] Used test account B for ATO demonstration (not real user)
  [ ] Steps are reproducible in sequence
  [ ] CVSS score calculated
  [ ] Title follows formula
  [ ] Impact section demonstrates, not speculates
  [ ] Evidence sanitized (no PII, no live session cookies)
