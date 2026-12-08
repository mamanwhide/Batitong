"""Deterministic tests for the Phase 2A campaign blackboard.

Run from the repo root:
    python3 -m unittest discover -s mcp/tests -v
"""

from __future__ import annotations

import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[1]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from api import blackboard as bb  # noqa: E402


class FakeClock:
    def __init__(self, start: float = 1_700_000_000.0) -> None:
        self.now = float(start)

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += float(seconds)


class FakeData:
    def __init__(self) -> None:
        self.campaign = {
            "id": "camp_1",
            "target_id": "tgt_1",
            "project_id": "proj_1",
            "engagement_mode": "pentest",
        }
        self.target = {"id": "tgt_1", "host": "example.com", "ip": "192.0.2.10"}
        self.vulns = [{
            "id": "vuln_1",
            "title": "Example finding",
            "severity": "high",
            "status": "confirmed",
            "category": "injection",
            "cvss_score": 8.1,
        }]
        self.infra = [{
            "id": "node_1",
            "node_type": "service",
            "label": "https",
            "host": "example.com",
            "ip": "192.0.2.10",
            "port": 443,
            "service": "https",
        }]
        self.access = [{
            "id": "acc_1",
            "kind": "credential",
            "value": "SECRET-TOKEN-MUST-NOT-LEAK",
            "obtained_from": "example.com/login",
            "scope": "operator",
            "usable_for": "auth",
            "privilege": "user",
            "finding_ids": ["vuln_1"],
        }]

    def loaders(self) -> bb.Loaders:
        return bb.Loaders(
            campaign=lambda cid: self.campaign if cid == "camp_1" else None,
            target=lambda tid: self.target if tid == "tgt_1" else None,
            vulnerabilities=lambda cid: list(self.vulns),
            infrastructure=lambda cid: list(self.infra),
            access=lambda cid: list(self.access),
        )


class BlackboardTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        os.chmod(self.tmp, 0o700)
        self.clock = FakeClock()
        self.data = FakeData()
        self.root = self.tmp / "blackboard"
        self.bb = bb.BlackboardStore(self.root, self.data.loaders(), now=self.clock)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_fact_dedupes_and_upserts(self) -> None:
        first = self.bb.add_fact("camp_1", kind="asset", key="example.com",
                                 value={"host": "example.com"}, confidence="confirmed")
        second = self.bb.add_fact("camp_1", kind="asset", key="example.com",
                                  value={"host": "example.com", "port": 443})
        self.assertEqual(first["id"], second["id"])
        self.assertTrue(second.get("deduplicated"))
        snap = self.bb.snapshot("camp_1", include_projection=False)
        self.assertEqual(snap["counts"]["facts_explicit"], 1)
        self.assertEqual(snap["facts"][0]["value"]["port"], 443)

    def test_hint_dedupes(self) -> None:
        a = self.bb.add_hint("camp_1", text="Try the partner portal")
        b = self.bb.add_hint("camp_1", text="Try the partner portal")
        self.assertEqual(a["id"], b["id"])
        self.assertTrue(b.get("deduplicated"))
        self.assertEqual(self.bb.snapshot("camp_1")["counts"]["hints"], 1)

    def test_propose_intent_dedupes(self) -> None:
        a = self.bb.propose_intent("camp_1", title="Exploit SQLi", plane="web",
                                   specialist="pentest", objective="prove impact")
        b = self.bb.propose_intent("camp_1", title="Exploit SQLi", plane="web",
                                   specialist="pentest", objective="prove impact")
        self.assertEqual(a["id"], b["id"])
        self.assertTrue(b.get("deduplicated"))
        snap = self.bb.snapshot("camp_1", include_projection=False)
        self.assertEqual(snap["counts"]["intents"], 1)
        self.assertEqual(snap["counts"]["open_intents"], 1)

    def test_claim_and_finish_fencing(self) -> None:
        intent = self.bb.propose_intent("camp_1", title="Exploit SQLi")
        claim_a = self.bb.claim_intent("camp_1", intent_id=intent["id"], owner="agent-a")
        self.assertTrue(claim_a["ok"])
        self.assertEqual(claim_a["generation"], 1)

        claim_b = self.bb.claim_intent("camp_1", intent_id=intent["id"], owner="agent-b")
        self.assertFalse(claim_b["ok"])
        self.assertEqual(claim_b["error"], "leased")

        stale = self.bb.finish_intent(
            "camp_1", intent_id=intent["id"], owner="agent-a", generation=0, status="done"
        )
        self.assertFalse(stale["ok"])
        self.assertEqual(stale["error"], "stale_lease")

        done = self.bb.finish_intent(
            "camp_1", intent_id=intent["id"], owner="agent-a",
            generation=claim_a["generation"], status="done", outcome="proved",
        )
        self.assertTrue(done["ok"])
        self.assertEqual(done["intent"]["status"], "done")
        self.assertEqual(done["intent"]["outcome"], "proved")

        again = self.bb.claim_intent("camp_1", intent_id=intent["id"], owner="agent-b")
        self.assertFalse(again["ok"])
        self.assertEqual(again["error"], "intent already finished")

    def test_expired_lease_can_be_reclaimed(self) -> None:
        intent = self.bb.propose_intent("camp_1", title="Exploit SQLi")
        claim_a = self.bb.claim_intent(
            "camp_1", intent_id=intent["id"], owner="agent-a", lease_seconds=60
        )
        self.assertTrue(claim_a["ok"])
        self.clock.advance(61)
        claim_b = self.bb.claim_intent("camp_1", intent_id=intent["id"], owner="agent-b")
        self.assertTrue(claim_b["ok"])
        self.assertEqual(claim_b["generation"], 2)
        self.assertEqual(claim_b["intent"]["lease"]["owner"], "agent-b")

    def test_release_returns_to_proposed(self) -> None:
        intent = self.bb.propose_intent("camp_1", title="Exploit SQLi")
        claim = self.bb.claim_intent("camp_1", intent_id=intent["id"], owner="agent-a")
        released = self.bb.finish_intent(
            "camp_1", intent_id=intent["id"], owner="agent-a",
            generation=claim["generation"], status="released", outcome="blocked by WAF",
        )
        self.assertTrue(released["ok"])
        self.assertEqual(released["intent"]["status"], "proposed")
        self.assertEqual(released["intent"]["lease"]["owner"], "")
        reclaim = self.bb.claim_intent("camp_1", intent_id=intent["id"], owner="agent-b")
        self.assertTrue(reclaim["ok"])

    def test_snapshot_projects_safe_facts(self) -> None:
        explicit = self.bb.add_fact(
            "camp_1", kind="asset", key="example.com",
            value={"host": "example.com", "note": "explicit wins"},
        )
        snap = self.bb.snapshot("camp_1")
        ids = {f["id"] for f in snap["facts"]}
        self.assertIn("fact_asset_target", ids)
        self.assertIn("fact_finding_vuln_1", ids)
        self.assertIn("fact_asset_node_1", ids)
        self.assertIn("fact_access_acc_1", ids)
        self.assertIn(explicit["id"], ids)
        explicit_fact = next(f for f in snap["facts"] if f["id"] == explicit["id"])
        self.assertEqual(explicit_fact["value"]["note"], "explicit wins")
        target = next(f for f in snap["facts"] if f["id"] == "fact_asset_target")
        self.assertNotIn("note", target["value"])
        blob = json.dumps(snap)
        self.assertNotIn("SECRET-TOKEN-MUST-NOT-LEAK", blob)

    def test_seed_intents_dedupes(self) -> None:
        directives = [
            {"kind": "exploit", "specialist": "pentest", "objective": "prove SQLi", "priority": 1},
            {"kind": "close_out", "specialist": "verifier", "objective": "close dead lead", "priority": 4},
        ]
        first = self.bb.seed_intents("camp_1", directives, max_intents=8)
        self.assertEqual(first["count"], 2)
        second = self.bb.seed_intents("camp_1", directives, max_intents=8)
        self.assertEqual(second["count"], 2)
        self.assertEqual(len(second["created"]), 0)
        self.assertEqual(len(second["existing"]), 2)

    def test_atomic_permissions(self) -> None:
        self.bb.add_fact("camp_1", kind="asset", key="example.com", value={"host": "example.com"})
        path = self.root / "camp_1.json"
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(self.root.stat().st_mode), 0o700)

    def test_dispatch_audit_is_observable(self) -> None:
        self.root.mkdir(parents=True, exist_ok=True)
        audit = self.root / "camp_1.dispatch.jsonl"
        audit.write_text(
            json.dumps({"ts": "2026-01-01T00:00:00Z", "decision": "allow", "reason": "leased",
                        "subagent": "wordpress", "intent": "intent_a", "owner": "wordpress",
                        "generation": 1}) + "\n" +
            json.dumps({"ts": "2026-01-01T00:01:00Z", "decision": "deny", "reason": "stale GENERATION",
                        "subagent": "graphql"}) + "\n",
            encoding="utf-8",
        )
        snap = self.bb.snapshot("camp_1")
        self.assertEqual(snap["dispatch_audit"]["allowed"], 1)
        self.assertEqual(snap["dispatch_audit"]["denied"], 1)
        self.assertEqual(len(snap["dispatch_audit"]["events"]), 2)
        self.assertEqual(snap["dispatch_audit"]["events"][1]["reason"], "stale GENERATION")

    def test_corrupt_state_recovers(self) -> None:
        path = self.root / "camp_1.json"
        self.root.mkdir(parents=True, exist_ok=True)
        path.write_text("{not json", encoding="utf-8")
        snap = self.bb.snapshot("camp_1")
        self.assertEqual(snap["counts"]["facts_explicit"], 0)
        self.assertEqual(snap["counts"]["intents"], 0)


if __name__ == "__main__":
    unittest.main()
