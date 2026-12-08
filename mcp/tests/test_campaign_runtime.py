"""Deterministic tests for the Phase 1 campaign runtime.

Run from the repo root:
    python3 -m unittest discover -s mcp/tests -v

The module is stdlib-only, so these tests do not need FastAPI or Docker.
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

from api import campaign_runtime as cr  # noqa: E402


class FakeClock:
    def __init__(self, start: float = 1_700_000_000.0) -> None:
        self.now = float(start)

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += float(seconds)


class Harness:
    def __init__(self, tmp: Path, *, config: cr.RuntimeConfig | None = None) -> None:
        self.tmp = tmp
        self.path = tmp / "runtime.json"
        self.clock = FakeClock()
        self.launches: list[dict] = []
        self.alive: set[str] = set()
        self.launch_error: Exception | None = None
        self.admit_calls: list[dict] = []
        self.admit_result: tuple[bool, str, int] = (True, "", 0)
        self.admit_fn = None
        self.campaigns: dict[str, dict] = {}
        self.newer = False
        self.config = config or cr.RuntimeConfig(
            max_active=1,
            max_per_provider=1,
            max_attempts=2,
            tick_seconds=1.0,
        )
        self.runtime = self.make_runtime()

    def make_runtime(self) -> cr.CampaignRuntime:
        def launch(job):
            if self.launch_error:
                raise self.launch_error
            launch_id = f"launch{len(self.launches):04d}"
            self.launches.append(dict(job))
            self.alive.add(launch_id)
            return launch_id, 1000 + len(self.launches)

        def admit(job):
            self.admit_calls.append(dict(job))
            if self.admit_fn:
                return self.admit_fn(job)
            return self.admit_result

        hooks = cr.RuntimeHooks(
            launch=launch,
            admit=admit,
            launch_alive=lambda lid: lid in self.alive,
            campaign=lambda cid: self.campaigns.get(cid),
            now=self.clock,
            newer_campaign=lambda camp: self.newer,
        )
        return cr.CampaignRuntime(self.path, hooks, config=self.config)

    def schedule(self, cid: str = "camp_1", **kwargs) -> dict:
        params = dict(
            target="example.com",
            prompt='TARGET: example.com MODE="pentest"',
            model="opencode/big-pickle",
            mode="pentest",
            delay_seconds=0,
            interval_seconds=0,
            max_runs=1,
            reason="operator",
        )
        params.update(kwargs)
        return self.runtime.schedule(cid, **params)

    def finish_launch(self, index: int = 0) -> None:
        self.alive.discard(f"launch{index:04d}")


class CampaignRuntimeTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        os.chmod(self.tmp, 0o700)
        self.h = Harness(self.tmp)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_schedule_is_idempotent_and_secure(self) -> None:
        first = self.h.schedule()
        second = self.h.schedule(delay_seconds=60)
        self.assertEqual(first["id"], second["id"])
        self.assertTrue(second.get("deduplicated"))
        self.assertEqual(len(self.h.runtime.list_jobs()), 1)
        state = self.h.runtime.status()
        self.assertEqual(state["active_jobs"], 1)
        mode = stat.S_IMODE(self.h.path.stat().st_mode)
        self.assertEqual(mode, 0o600)
        parent_mode = stat.S_IMODE(self.tmp.stat().st_mode)
        self.assertEqual(parent_mode, 0o700)

    def test_rescheduling_a_due_job_postpones_it(self) -> None:
        first = self.h.schedule(delay_seconds=0)
        second = self.h.schedule(delay_seconds=3600)
        self.assertEqual(first["id"], second["id"])
        self.h.runtime.tick()
        self.assertEqual(len(self.h.launches), 0)
        current = self.h.runtime.list_jobs()[0]
        next_run = cr.parse_iso(current["next_run_at"])
        self.assertGreaterEqual(next_run - self.h.clock.now, 3595)

    def test_global_cap_defers_then_runs(self) -> None:
        self.h.schedule("camp_1")
        self.h.runtime.tick()
        self.assertEqual(len(self.h.launches), 1)

        self.h.schedule("camp_2")
        self.h.runtime.tick()
        self.assertEqual(len(self.h.launches), 1, "second launch must be deferred")
        jobs = {j["campaign_id"]: j for j in self.h.runtime.list_jobs()}
        self.assertEqual(jobs["camp_2"]["status"], "pending")

        # First launch exits -> next tick admits the queued job.
        self.h.finish_launch(0)
        self.h.clock.advance(20)
        self.h.runtime.tick()
        self.assertEqual(len(self.h.launches), 2)

    def test_account_cooldown_defers_without_burning_quota(self) -> None:
        self.h.admit_result = (False, "zen account cooldown 120s", 120)
        job = self.h.schedule()
        self.h.runtime.tick()
        self.assertEqual(len(self.h.launches), 0)
        current = self.h.runtime.list_jobs()[0]
        self.assertEqual(current["id"], job["id"])
        self.assertEqual(current["status"], "pending")
        self.assertIn("cooldown", current["last_admission"])
        next_run = cr.parse_iso(current["next_run_at"])
        self.assertGreaterEqual(next_run - self.h.clock.now, 115)

    def test_launch_failure_backoff_then_failed(self) -> None:
        self.h.launch_error = RuntimeError("docker unavailable")
        job = self.h.schedule()
        self.h.runtime.tick()
        current = self.h.runtime.list_jobs()[0]
        self.assertEqual(current["status"], "pending")
        self.assertEqual(current["attempts"], 1)
        self.h.clock.advance(31)
        self.h.runtime.tick()
        current = self.h.runtime.list_jobs()[0]
        self.assertEqual(current["status"], "failed")
        self.assertEqual(current["id"], job["id"])
        self.assertEqual(len(self.h.launches), 0)

    def test_interval_reschedules_until_max_runs(self) -> None:
        self.h.schedule(interval_seconds=300, max_runs=2)
        self.h.runtime.tick()
        self.assertEqual(len(self.h.launches), 1)

        self.h.finish_launch(0)
        self.h.runtime.tick()
        current = self.h.runtime.list_jobs()[0]
        self.assertEqual(current["status"], "pending")
        self.assertEqual(current["runs"], 1)

        self.h.clock.advance(301)
        self.h.runtime.tick()
        self.assertEqual(len(self.h.launches), 2)
        self.h.finish_launch(1)
        self.h.runtime.tick()
        current = self.h.runtime.list_jobs()[0]
        self.assertEqual(current["status"], "done")
        self.assertEqual(current["runs"], 2)

    def test_restart_requeues_interval_job_with_runs_remaining(self) -> None:
        self.h.schedule(interval_seconds=300, max_runs=2)
        self.h.runtime.tick()
        self.assertEqual(self.h.runtime.list_jobs()[0]["status"], "running")

        restarted = self.h.make_runtime()
        restarted.recover_startup()
        current = restarted.list_jobs()[0]
        self.assertEqual(current["status"], "pending")
        self.assertIn("restart", current["last_error"])
        next_run = cr.parse_iso(current["next_run_at"])
        self.assertGreaterEqual(next_run - self.h.clock.now, 115)

    def test_restart_does_not_duplicate_completed_one_off(self) -> None:
        self.h.schedule(max_runs=1)
        self.h.runtime.tick()
        self.assertEqual(self.h.runtime.list_jobs()[0]["status"], "running")

        restarted = self.h.make_runtime()
        restarted.recover_startup()
        current = restarted.list_jobs()[0]
        self.assertEqual(current["status"], "done")
        self.assertIn("assumed complete", current["last_error"])

    def test_cancel_prevents_launch(self) -> None:
        job = self.h.schedule()
        cancelled = self.h.runtime.cancel(job["id"])
        self.assertEqual(cancelled["status"], "cancelled")
        self.h.runtime.tick()
        self.assertEqual(len(self.h.launches), 0)

    def test_corrupt_state_is_quarantined(self) -> None:
        self.h.path.write_text("{not json", encoding="utf-8")
        runtime = self.h.make_runtime()
        self.assertEqual(runtime.list_jobs(), [])
        quarantined = list(self.tmp.glob("runtime.json.corrupt.*"))
        self.assertEqual(len(quarantined), 1)

    def test_per_provider_cap(self) -> None:
        self.h.config.max_active = 2
        self.h.config.max_per_provider = 1
        self.h.runtime = self.h.make_runtime()
        self.h.schedule("camp_1", model="opencode/big-pickle")
        self.h.schedule("camp_2", model="opencode/big-pickle")
        self.h.runtime.tick()
        self.assertEqual(len(self.h.launches), 1)
        jobs = {j["campaign_id"]: j for j in self.h.runtime.list_jobs()}
        self.assertEqual(jobs["camp_2"]["status"], "pending")
        self.assertIn("provider opencode cap", jobs["camp_2"]["last_admission"])

    def test_auto_retest_status_and_daily_cap(self) -> None:
        self.h.config.auto_retest = ("failed",)
        self.h.config.auto_retest_max_per_day = 1
        self.h.runtime = self.h.make_runtime()
        self.h.campaigns["camp_a"] = {"id": "camp_a", "target_id": "t1", "date": "2026-01-01"}
        self.h.campaigns["camp_b"] = {"id": "camp_b", "target_id": "t1", "date": "2026-01-02"}

        camp = {"id": "camp_a", "target_id": "t1", "target_host": "example.com", "date": "2026-01-01"}
        job = self.h.runtime.note_terminal(
            camp, "failed", prompt='TARGET: example.com', model="opencode/big-pickle",
            mode="pentest", target="example.com",
        )
        self.assertIsNotNone(job)
        self.assertEqual(job["reason"], "auto_terminal")
        # Same campaign is watermarked: no duplicate.
        self.assertIsNone(self.h.runtime.note_terminal(
            camp, "failed", prompt='TARGET: example.com', model="opencode/big-pickle",
            mode="pentest", target="example.com",
        ))
        # A second failed campaign for the same target hits the daily cap.
        camp2 = {"id": "camp_b", "target_id": "t1", "target_host": "example.com", "date": "2026-01-02"}
        self.assertIsNone(self.h.runtime.note_terminal(
            camp2, "failed", prompt='TARGET: example.com', model="opencode/big-pickle",
            mode="pentest", target="example.com",
        ))
        state = json.loads(self.h.path.read_text(encoding="utf-8"))
        self.assertEqual(state["watermarks"]["auto_terminal"]["camp_b"]["skipped"], "daily_cap")

    def test_auto_retest_skips_when_newer_campaign_exists(self) -> None:
        self.h.config.auto_retest = ("failed",)
        self.h.runtime = self.h.make_runtime()
        self.h.newer = True
        camp = {"id": "camp_a", "target_id": "t1", "target_host": "example.com", "date": "2026-01-01"}
        self.assertIsNone(self.h.runtime.note_terminal(
            camp, "failed", prompt='TARGET: example.com', model="opencode/big-pickle",
            mode="pentest", target="example.com",
        ))
        state = json.loads(self.h.path.read_text(encoding="utf-8"))
        self.assertEqual(state["watermarks"]["auto_terminal"]["camp_a"]["skipped"], "newer_campaign")

    def test_auto_retest_default_off_records_watermark(self) -> None:
        camp = {"id": "camp_a", "target_id": "t1", "target_host": "example.com", "date": "2026-01-01"}
        self.assertIsNone(self.h.runtime.note_terminal(
            camp, "failed", prompt='TARGET: example.com', mode="pentest", target="example.com",
        ))
        state = json.loads(self.h.path.read_text(encoding="utf-8"))
        self.assertIn("camp_a", state["watermarks"]["auto_terminal"])
        self.assertEqual(state["watermarks"]["auto_terminal"]["camp_a"]["skipped"], "status")


if __name__ == "__main__":
    unittest.main()
