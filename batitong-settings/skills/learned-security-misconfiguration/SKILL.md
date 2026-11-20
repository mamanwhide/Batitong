---
name: learned-security-misconfiguration
description: Auto-synthesized field techniques for web, mined from Batitong's own confirmed findings. Additive knowledge; load when hunting web.
synthesized: true
source: batitong-auto
generated_at: 2026-07-27T18:43:30Z
---

# learned-security-misconfiguration — auto-synthesized skill

Batitong created this skill from its own repeated, evidence-backed findings because no equivalent skill existed. Additive technique knowledge only.

<!-- batitong:auto-learned:start -->
## Field-Learned Patterns — auto-synthesized (evidence-backed)

Techniques Batitong mined from its OWN confirmed/exploited findings across runs. Deterministic, additive knowledge — each traces to a real finding.

- **Missing Security Headers - No CSP, X-Frame-Options, or X-Content-Type-Options** — security_misconfiguration reached 'confirmed' at endpoint pattern '/login' _(seen 79×; evidence: camp_20260719_46aaa351; `lesson_3f380e08`)_
- **Spring Boot Actuator Endpoints Exposed Behind WAF** — security_misconfiguration reached 'confirmed' at endpoint pattern '/actuator, /actuator/health, /actuator/env' _(seen 12×; evidence: camp_20260719_46aaa351; `lesson_eed7adbe`)_
- **CORS Misconfiguration: Duplicate Access-Control-Allow-Origin Headers with Wildcard** — misconfiguration reached 'confirmed' at endpoint pattern '/api/v5/version/web' _(seen 8×; evidence: camp_20260719_7a1835ab; `lesson_722fc88d`)_
- **Microsoft Entra ID Tenant Enables Device Code Authentication Flow** — security_misconfiguration reached 'confirmed' at endpoint pattern '/4fb849fe-c58e-4fe5-875b-9658ad264da2/v2.0/.well-known/openid-configuration' _(seen 3×; evidence: camp_20260806_8f1bae5f; `lesson_e37d4ff8`)_
- **gojekapi.com subdomain courier.gojekapi.com resolves to third-party GCP load balancer serving unrelated loanplant.com (F** — security_misconfiguration reached 'confirmed' at endpoint pattern '/(root)' _(seen 3×; evidence: camp_20260804_5a943bee; `lesson_bfe8cf90`)_
- **Kubernetes API Server Exposed to Internet at gomed.gojekapi.com** — security_misconfiguration reached 'confirmed' at endpoint pattern '/(root)' _(seen 3×; evidence: camp_20260805_a061fa39; `lesson_6a849092`)_
- **Internet-exposed cPanel & WHM control panels on origin (ports 2083/2087) — same host as WordPress** — security_misconfiguration reached 'confirmed' at endpoint pattern '/(root)' _(seen 2×; evidence: camp_20260803_f953dd35; `lesson_5a28bcea`)_
- **Spring Boot Actuator WAF Bypass via Semicolon Path Manipulation - Full Environment Disclosure** — security_misconfiguration reached 'exploited' at endpoint pattern '/actuator;/env' _(seen 2×; evidence: camp_20260724_b99def1a; `lesson_982305be`)_

<!-- batitong:auto-learned:end -->
