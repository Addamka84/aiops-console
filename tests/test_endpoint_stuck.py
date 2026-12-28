"""Beragadt LLM-vegpont: az /api/tags valaszol, de a modell nem general (EndpointPool.no_answer / check_gen, GEN_CHECK_TIMEOUT).
Futtatas (a stacks/aiops-console mappabol): python3 -m unittest discover -s tests
"""
import json
import os
import sys
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler
from unittest import mock
from _base import IsolatedTestCase

HERE = os.path.dirname(os.path.abspath(__file__))
os.environ.setdefault("STATE_FILE", os.path.join(os.environ.get("TEMP", "/tmp"), "aiops-test-state.json"))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "src"))
import aiops  # noqa: E402
import core  # noqa: E402
import jobs  # noqa: E402
import knownrules  # noqa: E402
import llm  # noqa: E402
import metrics  # noqa: E402
import prefilter  # noqa: E402
import settings  # noqa: E402
from test_aiops import start  # noqa: E402

MODEL = "qwen3.5:9b"
GOOD = json.dumps({"summary": "ok", "all_clear": True, "issues": []})


class Fake:
    """Hamis modellszerver: a lista (GET) mindig jo; a generalas menet kozben allithato. hang: a megadott fajtak ('job', 'check') nem kapnak valaszt."""

    def __init__(self):
        self.hang, self.status, self.content, self.done = set(), 200, GOOD, "stop"
        self.posts, self.release = [], threading.Event()
        me = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _send(self, obj, code=200):
                data = json.dumps(obj).encode()
                try:
                    self.send_response(code)
                    self.send_header("Content-Length", str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)
                except OSError:
                    pass

            def do_GET(self):
                self._send({"data": [{"id": MODEL}]} if self.path.startswith("/v1") else {"models": [{"name": MODEL}]})

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))))
                n = body.get("options", {}).get("num_predict", body.get("max_tokens"))
                kind = "check" if n < 100 else "job"
                me.posts.append((kind, self.path, body))
                if kind in me.hang:
                    me.release.wait(10)
                    return
                if self.path.startswith("/v1"):
                    self._send({"choices": [{"message": {"content": me.content}, "finish_reason": me.done}]}, me.status)
                else:
                    self._send({"message": {"content": me.content}, "done_reason": me.done}, me.status)
        self.srv, self.url = start(H)

    def kinds(self):
        return [p[0] for p in self.posts]

    def close(self):
        self.release.set()
        self.srv.shutdown()


class Base(IsolatedTestCase):
    def setUp(self):
        self.saved = dict(core.CFG)
        core.CFG.update(PROBE_TIMEOUT=1, ENDPOINT_CHECK_S=60, GEN_TIMEOUT=0.3, GEN_CHECK_TIMEOUT=0.3, BACKOFF_MIN=120, BACKOFF_MAX=1800, LLM_API="ollama")
        self.fakes = []

    def tearDown(self):
        for f in self.fakes:
            f.close()
        core.CFG.clear()
        core.CFG.update(self.saved)

    def fake(self, **kw):
        f = Fake()
        for k, v in kw.items():
            setattr(f, k, v)
        self.fakes.append(f)
        return f

    def job(self, pool):
        """Egy digest-munka ures naploval; a tar es az ertesites nelkul."""
        raw = {s: [] for s in "abcde"}
        with mock.patch.object(prefilter, "collect", return_value=raw), mock.patch.object(prefilter, "build_input", return_value="x"), \
                mock.patch.object(jobs.alertev, "review_stats", return_value={}), mock.patch.object(jobs.vlogs, "vl_insert"), \
                mock.patch.object(jobs, "should_notify", return_value=False):
            return jobs.run_job({"kind": "digest", "window_from": "2026-12-28T05:00:00Z", "window_to": "2026-12-28T06:00:00Z"},
                                knownrules.Known(data={}), pool)

    def state(self, pool, i=0):
        return pool.status()[i]["state"]


class StuckTests(Base):
    def test_an_endpoint_that_lists_models_but_does_not_generate_becomes_stuck_and_stays_so(self):
        f = self.fake(hang={"job", "check"})
        pool = llm.EndpointPool([f.url], MODEL)
        pool.check_all()
        self.assertEqual(self.job(pool), "retry")
        self.assertIsNone(pool.pick())                       # mar a gyanu alatt sem kap munkat
        pool.check_gen()
        self.assertEqual(self.state(pool), "stuck")
        for _ in range(3):
            pool.check_all()                                 # a jo lista nem oldja fel
        st = pool.status()[0]
        self.assertEqual(st["state"], "stuck")
        self.assertIn("does not generate", st["why"])
        self.assertGreater(st["retry_in_s"], 100)
        self.assertIsNone(pool.pick())
        self.assertEqual(f.kinds(), ["job", "check"])        # egy eles munka es egy proba, tobb nem

    def test_the_next_endpoint_gets_the_job(self):
        bad, good = self.fake(hang={"job", "check"}), self.fake()
        pool = llm.EndpointPool([bad.url, good.url], MODEL)
        self.assertEqual(self.job(pool), "retry")
        self.assertEqual(self.job(pool), "done")
        self.assertEqual((bad.kinds(), good.kinds()), (["job"], ["job"]))

    def test_checks_back_off_and_a_good_check_brings_it_back(self):
        f = self.fake(hang={"job", "check"})
        pool = llm.EndpointPool([f.url], MODEL)
        self.job(pool)
        waits = []
        for _ in range(6):
            pool.check_gen()
            waits.append(round(pool.status()[0]["retry_in_s"] + 0.5, -1))
            pool.eps[0]["gen_due"] = 0.0
        self.assertEqual(waits, [120, 240, 480, 960, 1800, 1800])
        f.hang = set()
        pool.check_gen()
        self.assertEqual((self.state(pool), pool.status()[0]["why"]), ("up", ""))
        self.assertIsNotNone(pool.pick())

    def test_no_check_before_it_is_due(self):
        f = self.fake(hang={"job", "check"})
        pool = llm.EndpointPool([f.url], MODEL)
        self.job(pool)
        pool.check_gen()
        pool.check_gen()
        self.assertEqual(f.kinds(), ["job", "check"])

    def test_after_the_host_went_away_and_came_back_it_is_checked_at_once(self):
        f = self.fake(hang={"job", "check"})
        pool = llm.EndpointPool([f.url], MODEL)
        self.job(pool)
        pool.check_gen()
        pool.eps[0]["url"] = "http://127.0.0.1:9"            # ujraindul a gep
        pool.check_all()
        self.assertEqual(self.state(pool), "down")
        pool.check_gen()
        self.assertEqual(self.state(pool), "down")
        pool.eps[0]["url"], f.hang = f.url, set()
        pool.check_all()
        pool.check_gen()                                     # a 120 mp-es varakozas torlodott
        self.assertEqual(self.state(pool), "up")

    def test_a_host_that_is_gone_is_down_not_stuck(self):
        f = self.fake(hang={"job"})
        pool = llm.EndpointPool([f.url], MODEL)
        self.job(pool)
        pool.eps[0]["url"] = "http://127.0.0.1:9"
        pool.check_gen()
        self.assertEqual(self.state(pool), "down")

    def test_one_slow_request_is_not_stuck(self):
        f = self.fake(hang={"job"})
        pool = llm.EndpointPool([f.url], MODEL)
        self.job(pool)
        pool.check_gen()
        self.assertEqual(self.state(pool), "up")
        self.assertIsNotNone(pool.pick())

    def test_short_checks_pass_but_every_analysis_times_out(self):
        f = self.fake(hang={"job"})
        pool = llm.EndpointPool([f.url], MODEL)
        for _ in range(llm.DOWN_WARN_AFTER):
            self.assertEqual(self.job(pool), "retry")
            pool.check_gen()
        self.assertEqual(self.state(pool), "stuck")
        pool.check_all()
        self.assertIsNone(pool.pick())                       # a visszalepes alatt nem kap munkat
        self.assertEqual(len(f.posts), 2 * llm.DOWN_WARN_AFTER)
        pool.eps[0]["gen_until"] = 0.0                       # utana egy eles munka dont
        f.hang = set()
        self.assertEqual(self.job(pool), "done")
        self.assertEqual(self.state(pool), "up")

    def test_a_success_resets_the_failure_count(self):
        f = self.fake()
        pool = llm.EndpointPool([f.url], MODEL)
        for _ in range(llm.DOWN_WARN_AFTER + 1):
            f.hang = {"job"}
            self.job(pool)
            pool.check_gen()
            f.hang = set()
            self.assertEqual(self.job(pool), "done")
        self.assertEqual(self.state(pool), "up")

    def test_a_bad_answer_is_not_stuck(self):
        for kw in ({"done": "length"}, {"content": "not json"}, {"status": 404}):
            with self.subTest(kw):
                f = self.fake(**kw)
                pool = llm.EndpointPool([f.url], MODEL)
                self.assertEqual(self.job(pool), "retry")
                pool.check_gen()
                self.assertEqual(f.kinds(), ["job"])         # a modell dolgozott: nincs proba
                self.assertNotIn(self.state(pool), ("stuck", "suspect"))
                pool.check_all()
                self.assertEqual(self.state(pool), "up")

    def test_server_error_is_checked(self):
        f = self.fake(status=500)
        pool = llm.EndpointPool([f.url], MODEL)
        self.job(pool)
        pool.check_gen()
        self.assertEqual(self.state(pool), "stuck")

    def test_healthy_endpoint_is_never_asked_to_generate(self):
        f = self.fake()
        pool = llm.EndpointPool([f.url], MODEL)
        for _ in range(3):
            pool.check_all()
            pool.check_gen()
        self.assertEqual(f.posts, [])

    def test_the_check_is_small_and_does_not_reload_the_model(self):
        f = self.fake(hang={"job"})
        pool = llm.EndpointPool([f.url], MODEL)
        self.job(pool)
        pool.check_gen()
        (_, _, real), (_, path, body) = f.posts
        self.assertEqual((path, body["model"], body["options"]["num_predict"]), ("/api/chat", MODEL, 1))
        self.assertEqual((body["options"]["num_ctx"], body["keep_alive"]), (real["options"]["num_ctx"], real["keep_alive"]))

    def test_openai_api(self):
        core.CFG["LLM_API"] = "openai"
        f = self.fake(hang={"job", "check"})
        pool = llm.EndpointPool([f.url], MODEL)
        self.assertEqual(self.job(pool), "retry")
        pool.check_gen()
        self.assertEqual(self.state(pool), "stuck")
        self.assertEqual(f.posts[-1][1], "/v1/chat/completions")
        f.hang = set()
        pool.eps[0]["gen_due"] = 0.0
        pool.check_gen()
        self.assertEqual(self.state(pool), "up")

    def test_stuck_is_logged_as_a_warning(self):
        f = self.fake(hang={"job", "check"})
        pool = llm.EndpointPool([f.url], MODEL)
        with mock.patch.object(llm, "log") as lg:
            self.job(pool)
            pool.check_gen()
        ev = [c.kwargs for c in lg.call_args_list if c.kwargs["event"] == "llm.endpoint.stuck"]
        self.assertEqual([e["level"] for e in ev], ["warning"])


class AroundTests(Base):
    def test_the_check_runs_from_the_background_tick(self):
        f = self.fake(hang={"job", "check"})
        saved = (aiops.POOL, dict(aiops._CHECK), aiops.STATUS.get("endpoints"))
        try:
            aiops.POOL = pool = llm.EndpointPool([f.url], MODEL)
            aiops._CHECK.update(pool=pool, last=time.monotonic())   # a rendes ellenorzes meg nem esedekes
            self.job(pool)
            aiops.endpoint_check_tick()
            self.assertEqual(aiops.STATUS["endpoints"][0]["state"], "stuck")
        finally:
            aiops.POOL = saved[0]
            aiops._CHECK.update(saved[1])
            aiops.STATUS["endpoints"] = saved[2]

    def test_metric_has_three_states(self):
        saved = aiops.STATUS.get("endpoints")
        try:
            aiops.STATUS["endpoints"] = [{"state": s} for s in ("up", "down", "down", "stuck", "suspect", "unknown")]
            text = metrics.render()
        finally:
            aiops.STATUS["endpoints"] = saved
        for s, n in (("up", 1), ("down", 3), ("stuck", 2)):
            self.assertIn(f'aiops_llm_endpoints{{state="{s}"}} {n}', text)

    def test_setting(self):
        for v in (10, 60, 300):
            self.assertEqual(settings.validate({"GEN_CHECK_TIMEOUT": v})[1], [], v)
        for v in (9, 301, "x", True):
            self.assertTrue(settings.validate({"GEN_CHECK_TIMEOUT": v})[1], v)


if __name__ == "__main__":
    unittest.main()
