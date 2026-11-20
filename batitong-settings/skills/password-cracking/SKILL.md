---
name: password-cracking
description: Offline credential/hash cracking methodology for AUTHORIZED engagements — hash identification, hashcat & John the Ripper mode selection, wordlist strategy (rockyou, SecLists, corp-specific, cracked-recycling), rule-based mutation (best64/OneRuleToRuleThemAll/dive), mask/brute attacks, combinator/hybrid, and format-specific recipes for NTLM/NetNTLMv1-v2, Kerberos AS-REP/TGS (kerberoast/asreproast), MSCACHEv2 (DCC2), WPA (22000), JWT (HS256), bcrypt/scrypt/argon2, MD5/SHA family, /etc/shadow (sha512crypt/yescrypt), ZIP/RAR/7z/Office/PDF/KeePass/LUKS, and NTDS.dit/SAM. Covers GPU tuning, potfile hygiene, and cracking-vs-credential-stuffing distinction. Use after capturing hashes (from network-services, active-directory, post-exploitation, wireless-attacks, or a leaked dump) to recover plaintext for authorized proof.
sources: hashcat-wiki, JtR-docs, HackTricks
report_count: 0
---

## When to use
You captured hash material during an authorized engagement (SAM/NTDS.dit, responder NetNTLM, kerberoast TGS, WPA 22000, shadow, an encrypted archive/keystore) and need plaintext to prove impact. Cracking happens OFFLINE on your own hardware — it does not touch the target and has no lockout/rate-limit. (Online guessing = `hunt-brute-force`.)

## Step 1 — Identify the hash
```bash
hashid '<hash>'          # or name-that-hash / haiti
hashcat --help | grep -i <keyword>     # find the mode number
```
Common hashcat modes: NTLM **1000**, NetNTLMv2 **5600**, NetNTLMv1 **5500**, Kerberos TGS-REP(RC4) **13100**, AS-REP **18200**, DCC2/MSCACHEv2 **2100**, WPA **22000**, sha512crypt **1800**, bcrypt **3200**, MD5 **0**, SHA1 **100**, SHA256 **1400**, JWT(HS256) **16500**, KeePass **13400**, LUKS **14600**, Office2013+ **9600**, PDF **10700**, ZIP **13600**, 7z **11600**, RAR5 **13000**.

## Step 2 — Wordlist-first, then rules, then masks (cost order)
```bash
# 1) straight wordlist
hashcat -m <mode> hashes.txt rockyou.txt
# 2) wordlist + rules (highest ROI)
hashcat -m <mode> hashes.txt rockyou.txt -r rules/best64.rule
hashcat -m <mode> hashes.txt seclists.txt -r rules/OneRuleToRuleThemAll.rule
# 3) mask / brute (targeted keyspace)
hashcat -m <mode> hashes.txt -a 3 '?u?l?l?l?l?l?d?d'    # e.g. Summer2026 pattern
# 4) hybrid (wordlist + mask)
hashcat -m <mode> hashes.txt -a 6 words.txt '?d?d?d?d'
# 5) combinator (two wordlists)
hashcat -m <mode> hashes.txt -a 1 left.txt right.txt
```
Wordlists: rockyou, SecLists (Passwords/, Common-Credentials), CeWL-scraped from the target site, corp terms + seasons/years, and **recycle already-cracked passwords** (`--show` potfile → feed back as a wordlist with rules). Masks based on the org's observed policy (e.g. `Company@2026`).

## Step 3 — Format-specific extraction → crack
- **AD (post-DCSync / NTDS)**: `secretsdump.py -ntds NTDS.dit -system SYSTEM LOCAL` → NTLM (mode 1000). SAM: `secretsdump LOCAL -sam SAM -system SYSTEM`.
- **Kerberoast**: `GetUserSPNs.py -request` → TGS → mode 13100. **AS-REP roast**: `GetNPUsers.py` → mode 18200.
- **Responder NetNTLMv2** → mode 5600 (relay if crack fails — see `active-directory`/`post-exploitation`).
- **WPA**: `hcxpcapngtool` → `*.22000` → mode 22000.
- **Archives/keystores**: `zip2john`/`rar2john`/`office2john`/`pdf2john`/`keepass2john`/`bitwarden2john` → JtR or the matching hashcat mode.
- **JtR** equivalent for odd formats: `john --format=<fmt> --wordlist=... --rules hashes`; `john --show`.

## Step 4 — Tuning & hygiene
- `-O` (optimized kernels, shorter max len), `-w 3/4` (workload), `--status --status-timer=10`.
- `--increment` for progressive masks; `-S` for slow hashes on CPU.
- Potfile: cracked results persist in `~/.hashcat/hashcat.potfile`; use `--show`/`--left`. Keep engagement pots separate.
- Slow hashes (bcrypt/argon2/scrypt/DCC2) → tiny keyspace only; prioritize targeted masks + top rules, don't brute.

## Proof discipline
Deliver the recovered plaintext mapped to account/artifact, the mode + attack used, and crack rate/coverage. Redact full credentials in reports per `evidence-hygiene`. Recovered creds → hand to `active-directory`/`post-exploitation` for authorized reuse ONLY within scope. Report password-policy weakness (crack %, reused/seasonal patterns) as its own finding.

## References
- hashcat wiki (modes, rule-based attack, mask attack), John the Ripper docs, HackTricks: crypto/hashes, SecLists, Kaonashi/OneRule rule sets.
