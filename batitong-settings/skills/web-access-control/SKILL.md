---
name: web-access-control
description: IDOR, broken object-level authorization, horizontal/vertical privilege escalation, mass assignment, and insecure direct references via API parameters. Load when testing authorization.
---
# SKILL: web-access-control
SCOPE: IDOR, broken object-level authorization, horizontal/vertical privilege escalation,
       mass assignment, insecure direct reference via API parameters.
Load when testing multi-user applications or API endpoints with user-scoped data.

---
## IDOR DETECTION METHODOLOGY

  Step 1: Identify object references in requests
    - Numeric IDs:   /api/users/1234, /api/orders/5678
    - UUIDs:         /api/documents/3f4a9b...
    - Encoded refs:  base64, hash — decode and try neighboring values
    - Parameter IDs: ?user_id=123, ?doc=abc, ?account=456

  Step 2: Test with a SECOND controlled account
    Account A: owns object 1001 (yours)
    Account B: owns object 1002 (test victim)
    Test from A's session: GET /api/documents/1002
    Result: 200 with B's data = IDOR (horizontal)

  Step 3: Test vertical escalation
    Low-privilege user accessing admin-only endpoints:
    GET /api/admin/users   (as regular user)
    POST /api/admin/users/delete  (as regular user)

---
## IDOR PAYLOAD PATTERNS

  Numeric enumeration:
    /api/invoices/{{1-100}}  (Burp Intruder, sequential)

  UUID discovery (if leaked in API responses):
    Search responses for UUIDs → use them to access resources

  Indirect reference (ID in body):
    PUT /api/profile {"user_id": {{OTHER_ID}}, "email": "attacker@evil.com"}

  Mass assignment attack:
    POST /api/register {"username":"user","password":"pass","role":"admin"}
    PUT /api/profile {"name":"test","is_admin":true,"verified":true}

---
## HORIZONTAL vs VERTICAL ESCALATION

  Horizontal (same privilege, different user):
    Account A reads Account B's private data
    Account A modifies Account B's profile/settings
    Account A performs actions on Account B's behalf

  Vertical (low-priv → high-priv):
    User accesses admin panel
    User performs admin actions (delete user, view all users, change settings)
    User bypasses payment/subscription check

---
## API VERSION BYPASS

  If v2 has auth but v1 doesn't:
  GET /api/v2/users/123        → 403
  GET /api/v1/users/123        → 200 (old version without auth check)
  GET /api/v1.0/users/123
  GET /api/mobile/users/123

---
## FORCED BROWSING

  Admin/internal paths to try:
    /admin, /admin/, /administrator, /manage, /management
    /api/admin/*, /api/internal/*, /api/debug/*
    /dashboard, /console, /panel, /backstage
    /actuator (Spring Boot), /.env, /phpinfo.php

  Wordlist-based fuzzing:
    ffuf -w /usr/share/seclists/Discovery/Web-Content/api/api-endpoints.txt \
         -u "https://{{TARGET}}/api/FUZZ" -c -mc 200,201,204 -t 10

---
## IMPACT PROOF REQUIREMENTS

  IDOR (read):    Show other user's data from your session (different account credentials)
  IDOR (write):   Show modification of other user's data from your session
  Vertical:       Show admin action performed from low-privilege session
  Mass assign:    Show elevated role/privilege after object creation

  Always use TEST ACCOUNTS — never exploit real user data.

---
## ROUTING
  Auth bypass needed  → auth-session/SKILL.md
  WAF blocking        → bypass-evasion/SKILL.md
  Finding confirmed   → finding-qualification/SKILL.md
