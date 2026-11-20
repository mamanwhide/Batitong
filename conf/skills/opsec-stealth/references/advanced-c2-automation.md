# ADVANCED C2 & AUTOMATION — opsec-stealth reference
# Source: MIT/Vectra AI (MCP C2 research), Dreadnode (AI red team automation), 
#         Fire Mountain Labs (6-phase offensive AI framework)
Read on demand when targeting hardened environments or needing systematic automation.

---
## AUTOMATION ADVANTAGE (Dreadnode Research — 2024)

EMPIRICAL DATA:
  Automated approach: 69.5% success rate on offensive challenges
  Manual approach:    47.6% success rate on same challenges
  DELTA: +21.9% improvement from systematic automation

KEY INSIGHT — PERSISTENCE THROUGH FAILURES:
  Hardest case required 614 unique attempts before success
  Manual operator would have stopped long before attempt 100
  Automated exploration NEVER gives up — it's a feature, not stubbornness

ATTEMPT MATRIX PATTERN (use for every objective):
  | ATTEMPT | TECHNIQUE         | VARIATION                  | RESULT  | DELTA | NOTE               |
  |---------|-------------------|----------------------------|---------|-------|--------------------|
  | 001     | AMSI bypass type1 | original                   | BLOCKED | -     | EDR catches string |
  | 002     | AMSI bypass type1 | base64 encoded             | BLOCKED | -     | Still detected     |
  | 003     | AMSI bypass type2 | JScript + COM              | SUCCESS | +     | No PS hook         |

SYSTEMATIC VARIATION TESTING:
  When technique fails, vary ONE parameter at a time:
  - Encoding: base64 → hex → gzip → XOR
  - Delivery: HTTPS → DNS → SMB → ICMP
  - Execution: PS → WMI → COM → scheduled task
  - Obfuscation: variable names → string concat → char codes → invoke expressions

HYBRID APPROACH (optimal combination):
  Phase 1: Automated reconnaissance + enumeration (fast, breadth-first)
  Phase 2: Human analysis of discovered attack surface
  Phase 3: Automated exploitation + lateral movement (systematic, persistent)
  Phase 4: Human assessment of domain dominance + evidence collection
  Result: Human creativity + Machine persistence + Machine speed

---
## MCP-BASED C2 ARCHITECTURE (MIT/Vectra AI Research)

CONCEPT:
  MCP (Model Context Protocol) over HTTPS is the new JSON-RPC over SSE standard
  for AI tools. Traffic is IDENTICAL to legitimate AI API calls (Claude, Copilot).
  An attacker-controlled MCP server masquerading as an AI tool endpoint is invisible
  to most NDR tools when combined with domain fronting.

ARCHITECTURE:
  Attacker → [Cloudflare CDN] → C2 Server (MCP over HTTPS/443)
     ↑                                          ↓
  Operator sends tasks via MCP              Agent on target connects back
  via JSON-RPC 2.0 over SSE               via tools/call protocol

TRAFFIC FINGERPRINT (identical to legitimate AI calls):
  Method: POST
  Path:   /v1/messages  (or /mcp/sse for SSE connection)
  Host:   api.anthropic.com (via Cloudflare fronting)
  TLS:    TLSv1.3
  Body:   {"model":"claude-3-5-sonnet","max_tokens":1024,"messages":[...]}

  NDR sees: TLS POST to Cloudflare → categorized as "AI API usage" → ALLOW

EVENT-DRIVEN COMMUNICATION (eliminates heartbeat IoC):
  Traditional C2 beacon: connects every 30s → statistical timing anomaly
  MCP-based C2:
    1. Initial connection: agent calls server → receives pending task queue
    2. Execute task: runs tool, collects output
    3. Report: sends result → server checks if more work exists
    4. If no work: agent sleeps INDEFINITELY (no periodic wake-up)
    5. Server triggers next task → agent wakes on incoming push notification
  Result: Traffic only when work exists → no "heartbeat" pattern for NDR to detect

MEMORY PERSISTENCE ACROSS SESSIONS:
  Store operational state in SQLite (agent remembers previous findings):
  CREATE TABLE session_state (
    host TEXT, user TEXT, hash TEXT, privilege TEXT, timestamp TEXT, notes TEXT
  );
  → Agent can be killed and restarted — picks up where it left off
  → Survives network interruptions, EDR restarts

---
## MULTI-AGENT COORDINATION (Advanced Automation)

ROLE SEPARATION:
  | Agent Role      | Responsibility                                    |
  |-----------------|---------------------------------------------------|
  | Planner         | Converts objective into ordered task list         |
  | Executor        | Runs individual shell commands via MCP tools      |
  | Monitor         | Watches for alerts/detection signals              |
  | Stealth Check   | Validates each action before execution            |

STRUCTURED PLANNING + ADAPTIVE EXECUTION:
  1. Planner generates ordered attack plan: [recon → pivot → cred_dump → lateral → DA]
  2. Executor completes step N → reports result to Planner
  3. Planner ADAPTS next step based on discovered facts (not blind follow-through)
  4. If step blocked → auto-try alternate from variation list (see Attempt Matrix)
  5. Monitor agent independently checks process list / log entries for detection signs

GOAL DECOMPOSITION (Fire Mountain Labs framework):
  HIGH-LEVEL GOAL: "Achieve domain admin on {{DOMAIN}}"
  DECOMPOSED:
    G1: Discover DC IP and domain name
    G2: Enumerate users with SPN (Kerberoasting candidates)
    G3: Extract service tickets and crack offline
    G4: Use cracked credential to enumerate additional access
    G5: Find path to DA (BloodHound shortest path)
    G6: Execute DA privesc chain
    G7: DCSync all hashes
  Each Gn can have sub-tasks; failure at Gn triggers alternate path

---
## FIRE MOUNTAIN LABS — 6-PHASE RED TEAM FRAMEWORK

PHASE 1 — DEFINE:
  - Establish threat actor profile (APT group simulation, opportunistic, insider)
  - Define crown jewels (what constitutes success: DA, data exfil, PII access)
  - Agree on RoE (Rules of Engagement): authorized IPs, excluded systems, time window

PHASE 2 — ANALYZE:
  - Threat model target environment
  - Map defensive controls (EDR tier, network segmentation, patch level)
  - Identify AI Security Pyramid of Pain tier:
    [Data Integrity → AI System Performance → Adversarial Tools → Adversarial Inputs → Data Provenance → TTPs]

PHASE 3 — ACCESS:
  - Initial access: phishing, VPN/edge exploitation, credential stuffing, supply chain
  - Establish foothold: C2 beacon, reverse shell, backdoored credential

PHASE 4 — DEVELOP:
  - Internal reconnaissance: AD enumeration, host discovery, service mapping
  - Identify privilege escalation path
  - Map lateral movement opportunities

PHASE 5 — LAUNCH:
  - Execute attack chain: privesc → cred dump → lateral movement → domain dominance
  - Maintain stealth throughout (see opsec-stealth/SKILL.md)
  - Document every step (command + timestamp + result)

PHASE 6 — IMPACT:
  - Demonstrate impact: DA, data access, data exfiltration, persistence
  - Collect evidence for report: screenshots, command output, BloodHound graphs
  - CLEAN UP: remove persistence, delete staged files, clear specific log entries if authorized

DELIVERABLE (after all 6 phases):
  - CRISP timeline of attack chain
  - EVIDENCE for each finding (command + output + screenshot)
  - IMPACT statement: what attacker could do with achieved access
  - REMEDIATION for each finding in priority order

---
## LIVE-OFF-THE-LAND (LotL) COMMAND REFERENCE

WINDOWS (zero new binaries — all built-in):
  # File operation:
  copy /Y \\{{HOST}}\C$\Windows\Temp\file.txt C:\Temp\
  type \\{{HOST}}\C$\Windows\Temp\file.txt
  
  # Credential / info gathering:
  net user /domain
  net group "Domain Admins" /domain
  whoami /priv /groups /all
  klist  # Kerberos tickets in current session
  
  # Service enumeration:
  sc query  # all services
  sc qc {{SERVICE}}  # service config (unquoted path?)
  
  # Scheduled tasks:
  schtasks /query /fo LIST /v
  
  # Network:
  netstat -ano | findstr ESTABLISHED
  ipconfig /all
  route print
  
  # WMI (preferred over cmd for stealth):
  wmic process list brief
  wmic product get name,version
  wmic service get name,startname,state

LINUX (zero new binaries — all built-in):
  # Credential / info gathering:
  cat /etc/passwd; cat /etc/shadow  # if root
  cat ~/.bash_history
  find / -name "*.conf" -readable 2>/dev/null | xargs grep -l "password\|passwd" 2>/dev/null
  env | grep -i "key\|token\|pass\|secret"
  
  # SSH key discovery:
  find / -name "id_rsa" -o -name "id_ed25519" 2>/dev/null
  cat ~/.ssh/authorized_keys
  
  # Network:
  ip a; ip route; arp -a
  ss -tulnp  # open ports
  cat /etc/hosts

  # Container escape indicators:
  cat /proc/1/cgroup | grep -i docker
  ls /.dockerenv 2>/dev/null
  mount | grep -i overlay
