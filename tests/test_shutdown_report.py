"""Leallas: a meg futo szalak naplozasa (main.report_left_threads). A futo, mentett munka miatt varakozo munkaszal info, minden mas warning.
Futtatas (a stacks/aiops-console mappabol): python3 -m unittest discover -s tests -p test_shutdown_report.py
"""
import os
import sys
import unittest
from unittest import mock
from _base import IsolatedTestCase

HERE = os.path.dirname(os.path.abspath(__file__))
os.environ.setdefault("STATE_FILE", os.path.join(os.environ.get("TEMP", "/tmp"), "aiops-test-state.json"))
sys.path.insert(0, os.path.join(HERE, "..", "src"))

import core  # noqa: E402
import main  # noqa: E402

RUNNING = {"queue": [{"id": "j1", "kind": "digest", "running": True}, {"id": "j2", "kind": "incident", "running": False}]}
IDLE = {"queue": [{"id": "j2", "kind": "incident", "running": False}]}


class ReportTests(IsolatedTestCase):
    def report(self, left, status):
        with mock.patch.object(core, "log") as lg:
            main.report_left_threads(left, status)
        return lg.call_args_list

    def test_nothing_left_logs_nothing(self):
        self.assertEqual(self.report([], RUNNING), [])

    def test_worker_with_running_job_is_info(self):
        (c,) = self.report(["aiops-worker"], RUNNING)
        self.assertEqual(c.kwargs["event"], "service.stop.job_interrupted")
        self.assertEqual(c.kwargs.get("level", "info"), "info")
        self.assertEqual((c.kwargs["job_id"], c.kwargs["kind"]), ("j1", "digest"))

    def test_worker_without_running_job_is_warning(self):
        (c,) = self.report(["aiops-worker"], IDLE)
        self.assertEqual((c.kwargs["event"], c.kwargs["level"]), ("service.stop.threads_left", "warning"))
        (c,) = self.report(["aiops-worker"], {})
        self.assertEqual(c.kwargs["level"], "warning")

    def test_other_threads_are_warning_even_with_running_job(self):
        (c,) = self.report(["aiops-worker", "novelty"], RUNNING)
        self.assertEqual((c.kwargs["event"], c.kwargs["level"]), ("service.stop.threads_left", "warning"))
        self.assertIn("novelty", c.kwargs["threads"])


if __name__ == "__main__":
    unittest.main()
