---
name: learned-web
description: Auto-synthesized field techniques for web, mined from Batitong's own confirmed findings. Additive knowledge; load when hunting web.
synthesized: true
source: batitong-auto
generated_at: 2026-08-02T16:11:52Z
---

# learned-web — auto-synthesized skill

Batitong created this skill from its own repeated, evidence-backed findings because no equivalent skill existed. Additive technique knowledge only.

<!-- batitong:auto-learned:start -->
## Field-Learned Patterns — auto-synthesized (evidence-backed)

Techniques Batitong mined from its OWN confirmed/exploited findings across runs. Deterministic, additive knowledge — each traces to a real finding.

- **Missing Security Headers - No CSP, X-Frame-Options, or X-Content-Type-Options** — security_misconfiguration reached 'confirmed' at endpoint pattern '/login' _(seen 3×; evidence: camp_20260719_46aaa351; `lesson_3f380e08`)_
- **Spyware Functionality - Keyboard Logging, Screen Click Recording, Device Password Collection** — malicious_functionality reached 'confirmed' at endpoint pattern '/member/info/addkeyboardinput, /member/info/adddevicepassword, /remote/keyboardinputtext/list, /remote/screenclicklog/list' _(seen 3×; evidence: camp_20260719_46aaa351; `lesson_2c168742`)_
- **Severely outdated component stack — WP 6.3.8 + Yoast SEO Premium 15.7 + Visual Composer 4.4.2 + Smart Slider 3.5.1.x (al** — security_misconfiguration reached 'confirmed' at endpoint pattern '/wp-content/plugins/{js_composer,smart-slider-3,image-parallax-for-vc,themestudio-shortcodes-v1.0}' _(seen 2×; evidence: camp_20260803_f953dd35; `lesson_96c6ea28`)_
- **pfSense Firewall Admin Panel Exposed on Internet (202.158.108.131:443)** — exposed_infrastructure reached 'confirmed' at endpoint pattern '/(root)' _(seen 2×; evidence: camp_20260803_f953dd35; `lesson_1cb8cbb0`)_
- **MariaDB 10.6.19 Exposed on Origin Server 175.103.48.4:3306** — exposed_database reached 'confirmed' at endpoint pattern '/(root)' _(seen 2×; evidence: camp_20260803_f953dd35; `lesson_5a33e093`)_
- **Zabbix Server Trapper Port 10051 Exposed on Internet** — exposed_service reached 'confirmed' at endpoint pattern '/(root)' _(seen 2×; evidence: camp_20260803_f953dd35; `lesson_d41e7192`)_

<!-- batitong:auto-learned:end -->
