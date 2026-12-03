"""P2/9 munkasor: sorrend, hibas (merge) munka, hibas munkak listaja, allapotfajl (serult, regi, fsync), parancsok.
Futtatas (a stacks/aiops-console mappabol): python3 -m unittest discover -s tests
"""
import json
import os
import sys
import tempfile
import unittest
from unittest import mock
from _base import IsolatedTestCase

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "src"))
import aiops  # noqa: E402
import core  # noqa: E402
import jobqueue  # noqa: E402
import jobs  # noqa: E402
import metrics  # noqa: E402
import vlogs  # noqa: E402

T0 = 1_000_000.0


def job(kind, created, **kw):
    return {"kind": kind, "id": jobqueue.new_id(), "created": created, "attempts": 0, "key": kw.pop("key", ""),
            "window_from": "2026-11-12T00:00:00Z", "window_to": "2026-11-12T01:00:00Z", **kw}


class PickTests(IsolatedTestCase):
    def test_incident_before_older_digest(self):
        d, i = job("digest", T0 - 600), job("incident", T0 - 10)
        st = {"pending": [d, i], "failed": []}
        self.assertIs(jobqueue.pick(st, T0), i)
        jobqueue.remove(st, i)
        self.assertIs(jobqueue.pick(st, T0), d)

    def test_oldest_incident_first(self):
        a, b = job("incident", T0 - 5), job("incident", T0 - 50)
        self.assertIs(jobqueue.pick({"pending": [a, b]}, T0), b)

    def test_written_job_first(self):
        i, w = job("incident", T0 - 100), job("digest", T0 - 1, stage="written")
        self.assertIs(jobqueue.pick({"pending": [i, w]}, T0), w)

    def test_delayed_job_skipped(self):
        i, d = job("incident", T0 - 100, next_try=T0 + 30), job("digest", T0 - 1)
        st = {"pending": [i, d]}
        self.assertIs(jobqueue.pick(st, T0), d)
        self.assertIs(jobqueue.pick({"pending": [i]}, T0), None)
        self.assertIs(jobqueue.pick({"pending": [i]}, T0 + 31), i)


class ErrorTests(IsolatedTestCase):
    def setUp(self):
        core.CFG["JOB_MAX_ERRORS"] = 3
        self.ins = []
        p = mock.patch.object(vlogs, "vl_insert", side_effect=lambda evs: self.ins.extend(evs))
        p.start()
        self.addCleanup(p.stop)

    def test_backoff_then_failed_list(self):
        j = job("incident", T0, key="A1")
        st = {"pending": [j], "failed": []}
        self.assertFalse(jobqueue.on_error(st, j, KeyError("x"), T0))
        self.assertEqual((j["errors"], j["next_try"]), (1, T0 + 60))
        self.assertFalse(jobqueue.on_error(st, j, KeyError("x"), T0))
        self.assertEqual(j["next_try"], T0 + 120)
        before = metrics.JOBS.get(kind="incident", outcome="failed") if hasattr(metrics.JOBS, "get") else None
        self.assertTrue(jobqueue.on_error(st, j, KeyError("x"), T0))
        self.assertEqual(st["pending"], [])
        self.assertEqual(st["failed"][0]["id"], j["id"])
        self.assertIn("KeyError", st["failed"][0]["last_error"])
        self.assertEqual(self.ins[0]["kind"], "job_failed")
        self.assertEqual(self.ins[0]["alert_key"], "A1")
        if before is not None:
            self.assertEqual(metrics.JOBS.get(kind="incident", outcome="failed"), before + 1)

    def test_failed_list_is_bounded(self):
        core.CFG["JOB_MAX_ERRORS"] = 1
        st = {"pending": [], "failed": []}
        for n in range(jobqueue.FAILED_KEEP + 5):
            j = job("incident", T0 + n)
            st["pending"].append(j)
            jobqueue.on_error(st, j, ValueError(str(n)), T0)
        self.assertEqual(len(st["failed"]), jobqueue.FAILED_KEEP)
        self.assertIn("ValueError: 24", st["failed"][-1]["last_error"])

    def test_vl_failure_does_not_raise(self):
        core.CFG["JOB_MAX_ERRORS"] = 1
        j = job("digest", T0)
        st = {"pending": [j], "failed": []}
        with mock.patch.object(vlogs, "vl_insert", side_effect=OSError("down")):
            self.assertTrue(jobqueue.on_error(st, j, RuntimeError("boom"), T0))

    def test_retry_and_drop(self):
        core.CFG["JOB_MAX_ERRORS"] = 1
        a, b = job("incident", T0), job("digest", T0)
        st = {"pending": [a, b], "failed": []}
        jobqueue.on_error(st, a, KeyError("x"), T0)
        jobqueue.on_error(st, b, KeyError("y"), T0)
        self.assertTrue(jobqueue.retry_failed(st, a["id"], T0 + 500))
        self.assertEqual([j["id"] for j in st["pending"]], [a["id"]])
        self.assertEqual((a["errors"], a["created"]), (0, T0 + 500))
        self.assertNotIn("next_try", a)
        self.assertFalse(jobqueue.retry_failed(st, a["id"]))
        self.assertTrue(jobqueue.drop_failed(st, b["id"]))
        self.assertFalse(jobqueue.drop_failed(st, b["id"]))
        self.assertEqual(st["failed"], [])

    def test_snapshot(self):
        d, i, late = job("digest", T0 - 100), job("incident", T0 - 5, key="K"), job("incident", T0 - 500, next_try=T0 + 90, errors=1, last_error="KeyError: x")
        snap = jobqueue.snapshot({"pending": [d, late, i], "failed": []}, T0)
        self.assertEqual([v["id"] for v in snap["queue"]], [i["id"], d["id"], late["id"]])
        self.assertEqual(snap["queue"][2]["retry_in_s"], 90)
        self.assertEqual(snap["queue"][0]["age_s"], 5)
        json.dumps(snap)


class RunNextTests(IsolatedTestCase):
    def setUp(self):
        core.CFG["JOB_MAX_ERRORS"] = 2
        p = mock.patch.object(vlogs, "vl_insert", lambda evs: None)
        p.start()
        self.addCleanup(p.stop)

    def test_poison_job_does_not_block_the_queue(self):
        """Mint a 2026-11-i correlation KeyError: a kivetelt dobo incidens mellett az utana jovo incidens lefut."""
        bad, good = job("incident", 1.0, key="bad"), job("incident", 2.0, key="good")
        st = {"pending": [bad, good], "failed": []}
        ran = []

        def fake(j, known, pool):
            ran.append(j["key"])
            if j["key"] == "bad":
                raise KeyError("removed-asset")
            return "done"
        with mock.patch.object(jobs, "run_job", side_effect=fake):
            self.assertEqual(aiops.run_next(st, None, None), "error")
            self.assertEqual(aiops.run_next(st, None, None), "done")     # a hibas kesleltetve, a jo lefut
            self.assertEqual([j["key"] for j in st["pending"]], ["bad"])
            st["pending"][0]["next_try"] = 0
            self.assertEqual(aiops.run_next(st, None, None), "error")     # masodik hiba: a hibas munkak koze
        self.assertEqual(ran, ["bad", "good", "bad"])
        self.assertEqual(st["pending"], [])
        self.assertEqual(st["failed"][0]["key"], "bad")

    def test_on_start_sees_the_job_still_queued_and_running(self):
        """alpha.55 hiba: az uj munka csak a futas utan kerult a lemezre es a konzolra. Az on_start a run_job elott fut."""
        j = job("digest", 1.0, manual=True)
        st = {"pending": [j], "failed": []}
        seen = []

        def on_start(x):
            snap = jobqueue.snapshot(st, running=x["id"])
            seen.append((x["id"], [v["id"] for v in snap["queue"]], snap["queue"][0]["running"]))
        with mock.patch.object(jobs, "run_job", side_effect=lambda *a: seen.append("run") or "done"):
            aiops.run_next(st, None, None, on_start)
        self.assertEqual(seen, [(j["id"], [j["id"]], True), "run"])
        self.assertEqual(st["pending"], [])

    def test_running_job_is_listed_first(self):
        i, d = job("incident", T0 - 5), job("digest", T0 - 100)
        snap = jobqueue.snapshot({"pending": [i, d]}, T0, running=d["id"])
        self.assertEqual([(v["id"], v["running"]) for v in snap["queue"]], [(d["id"], True), (i["id"], False)])

    def test_retry_counts_attempts_not_errors(self):
        j = job("digest", 1.0)
        st = {"pending": [j], "failed": []}
        with mock.patch.object(jobs, "run_job", return_value="retry"):
            self.assertEqual(aiops.run_next(st, None, None), "retry")
        self.assertEqual((j["attempts"], j.get("errors", 0)), (1, 0))
        self.assertNotIn("next_try", j)
        self.assertIn("started", j)

    def test_commands_retry_and_drop(self):
        core.CFG["JOB_MAX_ERRORS"] = 1
        a = job("incident", 1.0)
        st = {"pending": [a], "failed": []}
        jobqueue.on_error(st, a, KeyError("x"))
        aiops.COMMANDS.put({"cmd": "job-retry", "id": a["id"]})
        aiops.handle_commands(st)
        self.assertEqual(st["pending"][0]["id"], a["id"])
        self.assertTrue(core.STATUS["last_command"]["ok"])
        aiops.COMMANDS.put({"cmd": "job-drop", "id": "000000000000"})
        aiops.handle_commands(st)
        self.assertFalse(core.STATUS["last_command"]["ok"])


class StateFileTests(IsolatedTestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        core.CFG["STATE_FILE"] = os.path.join(self.dir, "state.json")

    def tearDown(self):
        for f in os.listdir(self.dir):
            os.remove(os.path.join(self.dir, f))
        os.rmdir(self.dir)

    def test_round_trip_keeps_queue_and_failed(self):
        st = aiops.load_state()
        st["pending"].append(job("incident", T0, key="K", errors=1, next_try=T0 + 60))
        st["failed"].append(job("digest", T0, failed_at=T0))
        aiops.save_state(st)
        st2 = aiops.load_state()
        self.assertEqual(st2["pending"][0]["key"], "K")
        self.assertEqual(st2["pending"][0]["next_try"], T0 + 60)
        self.assertEqual(len(st2["failed"]), 1)
        self.assertEqual(os.listdir(self.dir), ["state.json"])     # nem marad .tmp

    def test_missing_file_is_silent_empty(self):
        with mock.patch.object(aiops, "log") as lg:
            st = aiops.load_state()
        self.assertEqual((st["pending"], st["failed"]), ([], []))
        lg.assert_not_called()

    def test_corrupt_file_is_logged_and_kept_aside(self):
        for content in ("{not json", "[1, 2]", json.dumps({"pending": "x"})):
            with open(core.CFG["STATE_FILE"], "w", encoding="utf-8") as f:
                f.write(content)
            with mock.patch.object(aiops, "log") as lg:
                st = aiops.load_state()
            self.assertEqual(st["pending"], [])
            self.assertEqual(lg.call_args.kwargs.get("level"), "error")
            self.assertEqual(lg.call_args.kwargs.get("event"), "state.load.failed")
            self.assertFalse(os.path.exists(core.CFG["STATE_FILE"]))
            bad = [f for f in os.listdir(self.dir) if ".bad-" in f]
            self.assertTrue(bad)
            for f in bad:
                os.remove(os.path.join(self.dir, f))

    def test_old_state_file_gets_ids(self):
        """Az alpha.54 allapotfajlja (id, failed nelkul) betoltheto; az uj mezok csak hozzaadottak."""
        old = {"pending": [{"kind": "digest", "created": T0, "attempts": 2, "window_from": "a", "window_to": "b"}],
               "last_digest_date": "2026-12-02", "recent_alert_keys": {}}
        with open(core.CFG["STATE_FILE"], "w", encoding="utf-8") as f:
            json.dump(old, f)
        st = aiops.load_state()
        self.assertEqual(st["failed"], [])
        self.assertRegex(st["pending"][0]["id"], r"^[0-9a-f]{12}$")
        self.assertEqual(st["pending"][0]["attempts"], 2)

    def test_fsync_is_called(self):
        with mock.patch.object(os, "fsync", wraps=os.fsync) as fs:
            aiops.save_state(aiops.load_state())
        self.assertGreaterEqual(fs.call_count, 1)


if __name__ == "__main__":
    unittest.main()
