"""Regression tests for the 2026-12-07 mode/domain gap fixes.

Covers:
  * SPA/API/nginx plane detection from infra `technology` (merchant campaign had
    planes=[] despite React/Go/nginx);
  * host-aware coverage credit (a finding on H proves H's planes were examined);
  * prior HIGH/CRITICAL finding re-verification gap across runs;
  * category aliases dedupe `cors` vs `cors_misconfiguration`;
  * host-aware target port merge + service technology sync;
  * report duration formatting.
"""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

_ROOT = Path(__file__).resolve().parents[1]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from api import live_push as lp  # noqa: E402


def _finding(category, title, endpoint, severity="low", status="confirmed"):
    return {
        "id": "vuln_" + category,
        "category": category,
        "title": title,
        "endpoint": endpoint,
        "severity": severity,
        "status": status,
        "evidence": {
            "raw_request": "GET " + endpoint + " HTTP/1.1",
            "raw_response": "HTTP/2 200",
        },
    }


class CoverageGapTests(unittest.TestCase):
    def _run(self, *, prior=None, vulns=None, tech=None, mode="bugbounty"):
        campaign = {
            "id": "camp_test",
            "target_id": "tgt_test",
            "engagement_mode": mode,
            "prior_intel": prior or {},
        }
        target = {
            "id": "tgt_test",
            "host": "merchant-mwp.example.com",
            "technologies": tech or [],
        }
        infra = [
            {"id": "target", "node_type": "target", "host": "merchant-mwp.example.com"},
            {"id": "svc1", "node_type": "service", "host": "merchant-mwp.example.com",
             "technology": "nginx", "port": 443},
            {"id": "svc2", "node_type": "service", "host": "api.example.com",
             "technology": "Go (REST API)", "port": 443},
            {"id": "tech1", "node_type": "technology", "host": "merchant-mwp.example.com",
             "label": "React SPA (Create React App)", "technology": "React"},
        ]
        with patch("api.json_storage.load_infrastructure", return_value=infra), \
             patch("api.json_storage.load_vulnerabilities", return_value=vulns or []), \
             patch("api.json_storage.load_target", return_value=target):
            return lp.compute_coverage(campaign)

    def test_spa_api_nginx_planes_and_host_credit(self):
        vulns = [
            _finding("cors_misconfiguration",
                     "CORS misconfiguration: arbitrary Origin reflection with credentials on api",
                     "https://api.example.com/1.0/*"),
            _finding("hardcoded_credentials",
                     "Hardcoded Basic-auth credential in production JS bundle",
                     "https://merchant-mwp.example.com/static/js/main.js"),
        ]
        cov = self._run(vulns=vulns)
        self.assertIn("react-spa", cov["planes_discovered"])
        self.assertIn("go-gin", cov["planes_discovered"])
        self.assertIn("nginx", cov["planes_discovered"])
        self.assertIn("react-spa", cov["planes_examined"])
        self.assertIn("go-gin", cov["planes_examined"])
        self.assertIn("nginx", cov["planes_examined"])
        self.assertEqual(cov["breadth_gaps"], [])
        self.assertTrue(cov["surface_gaps"], "web floor must apply to SPA/API")
        self.assertFalse(cov["complete"])

    def test_prior_high_finding_must_be_reverified_at_same_endpoint(self):
        prior = {
            "known_findings": [{
                "title": "Next.js Middleware Authorization Bypass (CVE-2025-29927)",
                "severity": "high",
                "category": "auth_bypass",
                "endpoint": "https://merchant.example.com/dashboard",
                "campaigns": ["camp_prior"],
            }]
        }
        # Same CVE reported at a different endpoint does NOT close the gap.
        vulns = [
            _finding("auth_bypass",
                     "Next.js Middleware Authorization Bypass (CVE-2025-29927)",
                     "https://merchant.example.com/api/users",
                     severity="low", status="suspected"),
        ]
        cov = self._run(prior=prior, vulns=vulns)
        self.assertEqual(len(cov["memory_finding_gaps"]), 1)
        self.assertEqual(cov["memory_finding_gaps"][0]["severity"], "high")
        self.assertFalse(cov["complete"])

        # A same-endpoint confirmed finding closes it.
        vulns2 = [
            _finding("auth_bypass",
                     "Next.js Middleware Authorization Bypass (CVE-2025-29927)",
                     "https://merchant.example.com/dashboard",
                     severity="high", status="exploited"),
        ]
        cov2 = self._run(prior=prior, vulns=vulns2)
        self.assertEqual(cov2["memory_finding_gaps"], [])

    def test_category_alias_dedupe(self):
        a = {"category": "cors", "title": "CORS arbitrary origin",
             "endpoint": "https://api.example.com/1.0/*"}
        b = {"category": "cors_misconfiguration", "title": "CORS arbitrary origin",
             "endpoint": "https://api.example.com/1.0/*"}
        self.assertTrue(set(lp._finding_dedup_keys(a)) & set(lp._finding_dedup_keys(b)))
        self.assertEqual(lp._canonical_category("cors"), "cors_misconfiguration")

    def test_endpoint_annotations_are_normalized(self):
        self.assertEqual(
            lp._norm_endpoint_key("https://merchant.example.com/dashboard (and /api/users, /api/x)"),
            "merchant.example.com/dashboard",
        )
        self.assertEqual(lp._endpoint_host("https://merchant.example.com/dashboard (and /api/x)"),
                         "merchant.example.com")

    def test_same_cve_across_category_aliases_dedupes(self):
        high = {
            "title": "Next.js Middleware Authorization Bypass (CVE-2025-29927) on merchant.example.com",
            "category": "access_control_bypass",
            "endpoint": "https://merchant.example.com/dashboard (and /api/users)",
        }
        low = {
            "title": "Next.js Middleware Authentication Bypass (CVE-2025-29927) — subrequest",
            "category": "auth_bypass",
            "endpoint": "https://merchant.example.com/dashboard",
        }
        self.assertTrue(set(lp._finding_dedup_keys(high)) & set(lp._finding_dedup_keys(low)))
        # Cross-run aggregation must group the same CVE+endpoint even when the
        # title wording and category alias differ.
        self.assertEqual(lp._finding_dedup_key(high), lp._finding_dedup_key(low))

    def test_exploited_prior_requires_exact_recipe(self):
        prior = {
            "known_findings": [{
                "title": "CVE-2025-29927 data exposure",
                "severity": "critical",
                "category": "auth_bypass",
                "endpoint": "https://merchant.example.com/dashboard",
                "status": "exploited",
                "max_status": "exploited",
                "campaigns": ["camp_prior"],
                "raw_request": (
                    "GET /dashboard?_rsc=test HTTP/1.1\n"
                    "Host: merchant.example.com\n"
                    "RSC: 1\n"
                    "x-middleware-subrequest: middleware:middleware:middleware:middleware:middleware"
                ),
            }]
        }
        # Same endpoint + confirmed page render, but WITHOUT RSC:1/_rsc= is not a
        # re-verification of the prior exploited data-access recipe.
        weak = _finding("auth_bypass", "CVE-2025-29927 data exposure",
                        "https://merchant.example.com/dashboard", severity="high",
                        status="confirmed")
        weak["exploitation_verdict"] = "not_exploitable"
        cov = self._run(prior=prior, vulns=[weak])
        self.assertEqual(len(cov["memory_finding_gaps"]), 1)
        self.assertFalse(cov["memory_finding_gaps"][0]["recipe_replayed"])
        self.assertFalse(cov["complete"])

        # Exact replay closes it.
        exact = _finding("auth_bypass", "CVE-2025-29927 data exposure",
                         "https://merchant.example.com/dashboard", severity="high",
                         status="confirmed")
        exact["exploitation_verdict"] = "not_exploitable"
        exact["evidence"]["commands"] = [
            "curl -H 'RSC: 1' -H 'x-middleware-subrequest: middleware:middleware:middleware:middleware:middleware' 'https://merchant.example.com/dashboard?_rsc=test'"
        ]
        cov2 = self._run(prior=prior, vulns=[exact])
        self.assertEqual(cov2["memory_finding_gaps"], [])

    def test_agent_side_evidence_placeholders_are_detected(self):
        bad = {"evidence": {"raw_response": '{"client_secret":"<redacted>"}'}}
        self.assertIn("evidence.raw_response", lp._evidence_placeholder_fields(bad))
        bad2 = {"evidence": {"raw_response": "password=***"}}
        self.assertIn("evidence.raw_response", lp._evidence_placeholder_fields(bad2))
        ok = {"evidence": {"raw_response": "HTTP/2 200\nAccess-Control-Allow-Origin: *"}}
        self.assertEqual(lp._evidence_placeholder_fields(ok), [])

    def test_push_finding_rejects_agent_redacted_evidence(self):
        campaign = {
            "id": "camp_test", "status": "running", "project_id": "proj",
            "target_id": "tgt", "stats": {},
        }
        finding = {
            "title": "test placeholder", "severity": "low",
            "category": "information_disclosure", "status": "confirmed",
            "endpoint": "https://example.com/x",
            "raw_request": "GET /x HTTP/1.1",
            "raw_response": 'HTTP/2 200\n{"client_secret":"<redacted>"}',
        }
        with patch.object(lp, "load_campaign", return_value=campaign), \
             patch.object(lp, "_read_json", return_value=[]), \
             patch.object(lp, "_write_json") as write_json, \
             patch.object(lp, "save_campaign") as save_campaign:
            res = lp.push_finding("camp_test", finding)
        self.assertEqual(res["status"], "rejected")
        self.assertEqual(res["reason"], "raw_evidence_placeholder")
        self.assertIn("raw_response", res["placeholder_fields"])
        self.assertFalse(write_json.called)
        self.assertFalse(save_campaign.called)

    def test_weaker_duplicate_cannot_overwrite_stronger_finding(self):
        campaign = {
            "id": "camp_test", "status": "running", "project_id": "proj",
            "target_id": "tgt", "stats": {"total_findings": 1},
        }
        existing = {
            "id": "vuln_high", "title": "CVE-2025-29927 on merchant",
            "category": "auth_bypass", "severity": "high", "status": "confirmed",
            "endpoint": "https://merchant.example.com/dashboard",
            "evidence": {"raw_response": "HTTP/2 200"}, "discovered_by_agent": "nodejs",
        }
        weaker = {
            "title": "CVE-2025-29927 on merchant",
            "category": "auth_bypass", "severity": "low", "status": "suspected",
            "endpoint": "https://merchant.example.com/dashboard",
            "evidence": {"raw_response": "HTTP/2 307"}, "discovered_by_agent": "nodejs",
        }
        with patch.object(lp, "load_campaign", return_value=campaign), \
             patch.object(lp, "_read_json", return_value=[existing]), \
             patch.object(lp, "_qualify_finding", side_effect=lambda c, f: (f, [])), \
             patch.object(lp, "_default_remediation", return_value="fix"), \
             patch.object(lp, "_write_json") as write_json, \
             patch.object(lp, "save_campaign") as save_campaign:
            res = lp.push_finding("camp_test", weaker)
        self.assertEqual(res["dedup_action"], "kept_stronger")
        self.assertFalse(write_json.called)
        self.assertFalse(save_campaign.called)

    def test_redteam_requires_exploitation_and_chain(self):
        # Low/info findings only: not a red-team objective.
        cov = self._run(mode="redteam", vulns=[
            _finding("information_disclosure", "Health endpoint", "https://api.example.com/healthz",
                     severity="low"),
        ])
        kinds = {g["kind"] for g in cov["redteam_gaps"]}
        self.assertIn("no_exploitation", kinds)
        self.assertIn("no_chain", kinds)
        self.assertFalse(cov["complete"])

        # Exploited + chain: objective gaps close (cleanup only applies after post-ex).
        v1 = _finding("auth_bypass", "Auth bypass", "https://api.example.com/dashboard",
                      severity="high", status="exploited")
        v1["chain"] = {"id": "chain_1", "step": 1}
        cov2 = self._run(mode="redteam", vulns=[v1])
        self.assertEqual(cov2["redteam_gaps"], [])
        self.assertIn("chain_1", cov2["chains_built"])

    def test_redteam_destructive_roe_is_authorization_not_forbidden(self):
        self.assertEqual(
            lp._roe_for_mode("redteam")["destructive_actions"],
            "requires_explicit_written_authorization",
        )
        self.assertEqual(lp._roe_for_mode("pentest")["destructive_actions"], "forbidden")
        self.assertEqual(lp._roe_for_mode("bugbounty")["destructive_actions"], "forbidden")

    def test_service_technology_and_host_aware_ports(self):
        target = {"id": "tgt", "ports": [{"port": 443, "protocol": "https",
                                          "service": "https", "product": "",
                                          "version": ""}],
                  "technologies": []}
        node = {"id": "svc", "node_type": "service", "host": "api.example.com",
                "port": 443, "protocol": "https", "service": "https",
                "technology": "React SPA (Create React App)"}
        campaign = {"target_id": "tgt"}
        with patch.object(lp, "load_target", return_value=target), \
             patch.object(lp, "save_target") as save:
            lp._sync_target_metadata_from_node(campaign, node)
        self.assertTrue(save.called)
        self.assertTrue(any(t.get("name") == "React SPA (Create React App)"
                            for t in target["technologies"]))
        hosts = {p.get("host") for p in target["ports"]}
        self.assertIn("api.example.com", hosts)
        self.assertIn("", hosts)  # legacy apex entry preserved

    def test_duration_formatting(self):
        self.assertEqual(lp._format_duration(1200), "20m 0s")
        self.assertEqual(lp._format_duration(3725), "1h 2m")
        self.assertEqual(lp._format_duration(0), "N/A")

    def test_incomplete_coverage_finalizes_as_partial(self):
        campaign = {
            "id": "camp_test",
            "date": "2026-12-07T00:00:00Z",
            "status": "running",
            "engagement_mode": "bugbounty",
            "target_id": "tgt",
            "stats": {"total_findings": 1},
            "report_path": "",
        }
        cov = {
            "complete": False,
            "coverage_pct": 100,
            "breadth_gaps": [],
            "memory_breadth_gaps": [],
            "memory_finding_gaps": [],
            "depth_gaps": [{"title": "CORS below ceiling", "category": "cors_misconfiguration"}],
            "chain_gaps": [],
            "exploitation_gaps": [],
            "surface_gaps": {},
        }
        with tempfile.TemporaryDirectory() as td:
            reports = Path(td)
            with patch.object(lp, "load_campaign", return_value=campaign), \
                 patch.object(lp, "save_campaign") as save, \
                 patch.object(lp, "compute_coverage", return_value=cov), \
                 patch.object(lp, "load_target", return_value={"host": "example.com"}), \
                 patch.object(lp, "save_target"), \
                 patch.object(lp, "_aggregate_target_intel", return_value={}), \
                 patch.object(lp, "_mine_lessons_from_campaign"), \
                 patch.object(lp, "synthesize_skills_from_lessons"), \
                 patch.object(lp, "REPORTS_DIR", reports):
                res = lp.finalize_campaign(
                    "camp_test", duration_seconds=1200,
                    report_markdown="# report\n" + ("x" * 3000),
                )
                written = list(reports.glob("bugbounty_report_example.com_*.md"))
        self.assertEqual(res["status"], "partial")
        self.assertEqual(campaign["status"], "partial")
        self.assertTrue(campaign.get("coverage_incomplete"))
        self.assertTrue(save.called)
        # Mode-aware report filename (the old code hard-coded pentest_report_*).
        self.assertTrue(written, "bugbounty report must not be named pentest_report_*")


    def test_finalize_merges_agents_dispatched_with_finding_attribution(self):
        campaign = {
            "id": "camp_test",
            "date": "2026-12-08T00:00:00Z",
            "status": "running",
            "engagement_mode": "pentest",
            "target_id": "tgt",
            "stats": {"total_findings": 1},
            "report_path": "",
            "agents_dispatched": [{"agent": "nodejs", "level": 1}],
        }
        cov = {
            "complete": True, "coverage_pct": 100,
            "breadth_gaps": [], "memory_breadth_gaps": [], "memory_finding_gaps": [],
            "depth_gaps": [], "chain_gaps": [], "exploitation_gaps": [],
            "surface_gaps": {},
        }
        with tempfile.TemporaryDirectory() as td, \
             patch.object(lp, "load_campaign", return_value=campaign), \
             patch.object(lp, "save_campaign"), \
             patch.object(lp, "compute_coverage", return_value=cov), \
             patch.object(lp, "load_target", return_value={"host": "example.com"}), \
             patch.object(lp, "save_target"), \
             patch.object(lp, "_aggregate_target_intel", return_value={}), \
             patch.object(lp, "_mine_lessons_from_campaign"), \
             patch.object(lp, "synthesize_skills_from_lessons"), \
             patch.object(lp, "REPORTS_DIR", Path(td)):
            lp.finalize_campaign(
                "camp_test", duration_seconds=1200,
                report_markdown="# report\n" + ("x" * 3000),
                agents_dispatched=[
                    {"agent": "tester", "level": 1},
                    {"agent": "orchestrator", "level": 0},
                ],
            )
        names = {a["agent"] for a in campaign["agents_dispatched"]}
        self.assertEqual(names, {"nodejs", "tester", "orchestrator"})
        self.assertEqual(campaign["cascade_depth"], 1)

    def test_not_exploitable_verdict_is_not_a_depth_gap(self):
        v = _finding("cors_misconfiguration",
                     "Credentialed CORS misconfiguration (origin reflected)",
                     "https://api.example.com/1.0/reference",
                     severity="medium", status="confirmed")
        v["exploitation_verdict"] = "not_exploitable"
        cov = self._run(vulns=[v], mode="pentest")
        self.assertEqual(cov["depth_gaps"], [])

    def test_evidence_headers_credit_stack_planes(self):
        v = _finding("security_misconfiguration",
                     "Verbose framework error leaks backend stack",
                     "https://other.example.com/login",
                     severity="low")
        v["description"] = ("The endpoint returns raw Go validator errors and uses the "
                            "Gin framework.")
        v["evidence"]["raw_response"] = (
            "HTTP/2 200\nserver: nginx\ncontent-type: application/json\n\n"
            '{"message":"Key: \'LoginRequest.Username\' failed validation"}'
        )
        cov = self._run(vulns=[v], mode="pentest")
        # The title is not about Go/nginx; the evidence body/header is.
        self.assertIn("go-gin", cov["planes_examined"])
        self.assertIn("nginx", cov["planes_examined"])

    def test_not_exploitable_results_are_not_chain_primitives(self):
        vulns = []
        for i in range(2):
            v = _finding("cors_misconfiguration", f"CORS misconfiguration {i}",
                         f"https://api.example.com/{i}", severity="medium")
            v["exploitation_verdict"] = "not_exploitable"
            vulns.append(v)
        cov = self._run(vulns=vulns, mode="bugbounty")
        self.assertEqual(cov["chain_gaps"], [])

    def test_prior_critical_reexploit_keeps_critical_severity(self):
        prior = {
            "known_findings": [{
                "title": "Next.js Middleware Authorization Bypass (CVE-2025-29927) on merchant.example.com",
                "category": "auth_bypass",
                "severity": "critical",
                "status": "exploited",
                "max_status": "exploited",
                "endpoint": "https://merchant.example.com/dashboard",
                "raw_request": "GET /dashboard HTTP/2\nHost: merchant.example.com\nRSC: 1\nx-middleware-subrequest: middleware",
            }]
        }
        campaign = {"id": "camp_test", "engagement_mode": "pentest", "prior_intel": prior}
        f = _finding("auth_bypass",
                     "CVE-2025-29927 unauthenticated dashboard data disclosure",
                     "https://merchant.example.com/dashboard",
                     severity="high", status="exploited")
        f["evidence"]["raw_response"] = (
            "HTTP/2 200\ncontent-type: text/x-component\n\n"
            '{"invoiceNumber":"INV-EXAMPLE","user":{"name":"User A"}}'
        )
        f["evidence"]["extracted_data"] = "5 live invoices + cashier user names"
        out, warnings = lp._qualify_finding(campaign, f)
        self.assertEqual(out["severity"], "critical")
        self.assertEqual(out.get("severity_floor_applied"), "prior_cross_run_critical")
        self.assertTrue(any("raised to 'critical'" in w for w in warnings))

        # A deliberate, explicit downgrade is still possible.
        f2 = _finding("auth_bypass",
                      "CVE-2025-29927 unauthenticated dashboard data disclosure",
                      "https://merchant.example.com/dashboard",
                      severity="high", status="exploited")
        f2["evidence"]["raw_response"] = f["evidence"]["raw_response"]
        f2["evidence"]["extracted_data"] = f["evidence"]["extracted_data"]
        f2["severity_override_reason"] = "data minimisation review by the engagement owner"
        out2, _ = lp._qualify_finding(campaign, f2)
        self.assertEqual(out2["severity"], "high")
        self.assertEqual(out2.get("severity_floor_waived"),
                         "data minimisation review by the engagement owner")


if __name__ == "__main__":
    unittest.main()
