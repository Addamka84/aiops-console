"""P0 3/3: every background loop stops on lifecycle.stop_all(), quickly and deterministically (no sleeping it out)."""
import os
import sys
import tempfile
import time
import unittest
from unittest import mock

from _base import IsolatedTestCase

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))
import aiops  # noqa: E402
import detectors  # noqa: E402
import lifecycle  # noqa: E402
import novelty  # noqa: E402
import rulesync  # noqa: E402
import supervisor  # noqa: E402

FAST_S = 2.0   # a loop that waits 20-60 s between rounds must still stop well within this


class Lifecycle(IsolatedTestCase):
    def stop_and_check(self, *names):
        t0 = time.monotonic()
        left = lifecycle.stop_all(timeout=FAST_S)
        took = time.monotonic() - t0
        self.assertEqual(left, [], f"still running after stop_all: {left}")
        self.assertLess(took, FAST_S)
        self.assertFalse({t.name for t in lifecycle.running()} & set(names))

    def test_sleep_returns_at_once_when_stopping(self):
        lifecycle.STOP.set()
        t0 = time.monotonic()
        self.assertTrue(lifecycle.sleep(30))
        self.assertLess(time.monotonic() - t0, 0.5)
        lifecycle.reset()
        self.assertFalse(lifecycle.sleep(0))

    def test_novelty_loop_stops(self):
        with mock.patch.object(novelty, "step") as step:
            lifecycle.start(novelty.run_loop, "novelty", args=(None, lambda: None), kwargs={"period_s": 60})
            for _ in range(50):
                if step.called:
                    break
                time.sleep(0.02)
            self.assertTrue(step.called)
            self.stop_and_check("novelty")

    def test_detector_and_supervisor_loops_stop(self):
        aiops.CFG["DETECTOR_MODE"] = "off"
        aiops.CFG["DETECTOR_INTERVAL_S"] = 300
        aiops.CFG["SUPERVISOR_MODE"] = "off"
        lifecycle.start(detectors.run_loop, "detectors")
        lifecycle.start(supervisor.run_loop, "supervisor", args=(None,))
        time.sleep(0.1)
        self.stop_and_check("detectors", "supervisor")

    def test_service_loop_stops_with_its_endpoint_check_and_saves_state(self):
        with tempfile.TemporaryDirectory() as d:
            aiops.CFG.update(STATE_FILE=os.path.join(d, "state.json"), LOOP_S=60, HEARTBEAT_S=0, INCIDENT_POLL_S=3600)
            quiet = {n: mock.DEFAULT for n in ("handle_commands", "schedule_digest", "poll_incidents", "poll_detectors",
                                              "flush_alerts", "expire_jobs", "EndpointPool")}
            with mock.patch.multiple(aiops, **quiet) as m:
                lifecycle.start(aiops.service_loop, "aiops-worker", args=(lambda: None, None))
                for _ in range(100):
                    if m["poll_detectors"].called:
                        break
                    time.sleep(0.02)
                self.assertTrue(m["poll_detectors"].called)
                self.stop_and_check("aiops-worker", "endpoint-check")
            self.assertTrue(os.path.exists(aiops.CFG["STATE_FILE"]))

    def test_rulesync_verify_gives_up_on_shutdown_without_a_verdict(self):
        lifecycle.STOP.set()
        with mock.patch.object(rulesync, "_reload_ok", side_effect=OSError("down")):
            ok, why = rulesync.verify(None, timeout_s=30)
        self.assertIsNone(ok)
        self.assertIn("shutdown", why)

    def test_rulesync_kick_starts_nothing_when_stopping(self):
        lifecycle.STOP.set()
        rulesync.kick(store=object())
        self.assertIsNone(rulesync._worker["thread"])

    def test_stop_all_reports_a_thread_that_ignores_stop(self):
        import threading
        release = threading.Event()
        lifecycle.start(release.wait, "stubborn", args=(5,))
        left = lifecycle.stop_all(timeout=0.2)
        self.assertEqual(left, ["stubborn"])
        release.set()
        lifecycle.stop_all(timeout=FAST_S)


if __name__ == "__main__":
    unittest.main()
