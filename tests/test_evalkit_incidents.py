"""evalkit incidents (P2/10): az incidens-esetek futtatoja az eles lancon (jobs._run_job replay), a gepelt es a valodi modellel.
Futtatas (a stacks/aiops-console mappabol): python3 -m unittest discover -s tests
"""
import contextlib
import copy
import io
import json
import os
import sys
import tempfile
import unittest
from _base import IsolatedTestCase

HERE = os.path.dirname(os.path.abspath(__file__))
os.environ.setdefault("STATE_FILE", os.path.join(os.environ.get("TEMP", "/tmp"), "aiops-test-state.json"))
sys.path.insert(0, os.path.join(HERE, ".."))
sys.path.insert(0, os.path.join(HERE, "..", "src"))
sys.path.insert(0, HERE)

import core  # noqa: E402
import jobs  # noqa: E402
import llm  # noqa: E402
import prefilter  # noqa: E402
import vlogs  # noqa: E402
from evalkit import incidents as inc, run  # noqa: E402
from test_aiops import make_ollama, start  # noqa: E402

CASES = os.path.join(HERE, "..", "evalkit", "incidents")


def quiet(fn, *a, **kw):
    with contextlib.redirect_stdout(io.StringIO()):
        return fn(*a, **kw)


class PublicSetTests(IsolatedTestCase):
    @classmethod
    def setUpClass(cls):
        cls.cases, cls.defaults = inc.load_cases(CASES)

    def test_every_public_case_passes_after_the_guards(self):
        rep = inc.run_all(self.cases, self.defaults)
        bad = {c["id"]: c["fails_final"] for c in rep["cases"] if not c["ok_final"]}
        self.assertEqual(bad, {})
        self.assertGreaterEqual(rep["n"], 12)

    def test_the_gate_bites_the_raw_answers_fail(self):
        rep = inc.run_all(self.cases, self.defaults)
        self.assertLess(rep["score"]["raw"], rep["n"] // 2, "most canned answers carry a typical model mistake")

    def test_a_disabled_guard_is_caught(self):
        orig = jobs.guard_burst
        jobs.guard_burst = lambda issues, rows, alerts=(): (issues, [])     # a "single short burst" vedelem kikapcsolva
        try:
            rep = inc.run_all([c for c in self.cases if c["id"] == "single-burst"], self.defaults)
        finally:
            jobs.guard_burst = orig
        self.assertFalse(rep["cases"][0]["ok_final"])

    def test_cases_are_fictional(self):
        for name in os.listdir(CASES):
            with open(os.path.join(CASES, name), encoding="utf-8") as f:
                text = f.read()
            for bad in ("192" + ".168.", "homesrv", "homenas", "nihil"):     # osszefuzve: a kiadas privatadat-szuroje a forrasban sem enged literalt
                self.assertNotIn(bad, text, name)

    def test_bypass_noise_lets_the_model_see_a_noise_line(self):
        case = copy.deepcopy(next(c for c in self.cases if c["id"] == "noise-only-skip"))
        self.assertTrue(inc.run_case(case, self.defaults)["ok_final"])            # zaj: modellhivas nelkul kimarad
        case["bypass_noise"] = True
        r = inc.run_case(case, self.defaults)
        self.assertFalse(r["ok_final"])                                           # most a modell is lefut (a gepelt valasz 'critical')
        self.assertIn("model was called", r["fails_final"][0])

    def test_global_state_is_restored(self):
        before = (prefilter.collect, vlogs.vl_query, llm.ollama_chat, core.TOPOLOGY, core.RULES, core.DIGEST_EXTRAS, core.CFG["MODEL"])
        inc.run_all(self.cases[:3], self.defaults)
        after = (prefilter.collect, vlogs.vl_query, llm.ollama_chat, core.TOPOLOGY, core.RULES, core.DIGEST_EXTRAS, core.CFG["MODEL"])
        self.assertEqual(before, after)


class CaseFormatTests(IsolatedTestCase):
    def base(self):
        return {"id": "x", "job": {"kind": "incident", "window_from": "2026-11-20T10:00:00Z", "window_to": "2026-11-20T10:30:00Z"}, "expect": {}}

    def test_valid(self):
        inc.check_case(self.base())

    def test_typos_fail_loudly(self):
        for mutate in (lambda c: c["expect"].update(maxx="low"), lambda c: c["expect"].update(max="severe"),
                       lambda c: c.update(expected={}), lambda c: c["job"].update(kind="heartbeat"), lambda c: c["job"].pop("window_to"),
                       lambda c: c.update(raw={"z": []}), lambda c: c.pop("expect")):
            c = self.base()
            mutate(c)
            with self.assertRaises((inc.CaseError, ValueError)):
                inc.check_case(c, "t.json")

    def test_duplicate_ids(self):
        with tempfile.TemporaryDirectory() as d:
            for n in ("a.json", "b.json"):
                with open(os.path.join(d, n), "w", encoding="utf-8") as f:
                    json.dump(self.base(), f)
            with self.assertRaises(inc.CaseError):
                inc.load_cases(d)


class JudgeTests(IsolatedTestCase):
    def test_severity_hosts_text(self):
        iss = [{"title": "NFS down", "severity": "high", "hosts": ["nas-01"], "evidence": "", "likely_cause": ""}]
        self.assertEqual(inc.judge_issues(iss, {"max": "high", "min": "medium", "hosts": ["NAS-01"], "must": "nfs"}), [])
        f = inc.judge_issues(iss, {"max": "medium", "no_hosts": ["nas-01"], "forbid": "down", "issues_max": 0})
        self.assertEqual(len(f), 4, f)

    def test_skip_both_ways(self):
        self.assertEqual(inc.judge_final({"skipped": "noise"}, {"skipped": True}, ""), [])
        self.assertTrue(inc.judge_final({"skipped": "noise"}, {}, ""))
        self.assertTrue(inc.judge_final({"issues": []}, {"skipped": True}, ""))

    def test_skip_ok_accepts_both(self):
        self.assertEqual(inc.judge_final({"skipped": "noise"}, {"skip_ok": True, "max": "low"}, ""), [])
        self.assertTrue(inc.judge_final({"issues": [{"severity": "high", "hosts": []}]}, {"skip_ok": True, "max": "low"}, ""))

    def test_regressions(self):
        base = {"cases": [{"id": "a", "ok_final": True}, {"id": "b", "ok_final": False}, {"id": "c", "ok_final": True}]}
        now = {"cases": [{"id": "a", "ok_final": False}, {"id": "b", "ok_final": False}, {"id": "c", "ok_final": True}, {"id": "d", "ok_final": False}]}
        self.assertEqual(inc.regressions(now, base), ["a"])


class RealModelTests(IsolatedTestCase):
    def setUp(self):
        self.saved = dict(core.CFG)
        core.CFG.update(PROBE_TIMEOUT=1, GEN_TIMEOUT=5)
        self.cases, self.defaults = inc.load_cases(CASES)
        self.case = next(c for c in self.cases if c["id"] == "rule-count-cap")

    def tearDown(self):
        core.CFG.clear()
        core.CFG.update(self.saved)

    def test_endpoint_answer_goes_through_the_guards(self):
        calls = []
        srv, url = start(make_ollama(models=("m:1",), chat_content=self.case["canned"], calls=calls))
        try:
            rep = inc.run_all([self.case], self.defaults, model="m:1", url=url, runs=3)
        finally:
            srv.shutdown()
        c = rep["cases"][0]
        self.assertEqual((c["runs"], c["pass_final"], c["pass_raw"]), (3, 3, 0))
        posts = [x for x in calls if x[0] == "POST"]
        self.assertEqual(len(posts), 3)
        self.assertEqual(posts[0][2]["model"], "m:1")

    def test_canned_expect_does_not_apply_to_a_real_model(self):
        good = copy.deepcopy(self.case["canned"])
        good["issues"][0]["severity"] = "medium"                  # jo valasz: nincs mit korlatozni, a vedelem nem lep kozbe
        srv, url = start(make_ollama(models=("m:1",), chat_content=good))
        try:
            rep = inc.run_all([self.case], self.defaults, model="m:1", url=url)
        finally:
            srv.shutdown()
        self.assertTrue(self.case["canned_expect"]["guard_must"])
        self.assertTrue(rep["cases"][0]["ok_final"], rep["cases"][0]["fails_final"])

    def test_a_crash_in_the_pipeline_is_the_case_error(self):
        orig = jobs.guard_burst
        jobs.guard_burst = lambda *a, **kw: 1 / 0
        try:
            rep = inc.run_all([self.case], self.defaults)
        finally:
            jobs.guard_burst = orig
        self.assertIn("ZeroDivisionError", rep["cases"][0]["error"])

    def test_unreachable_endpoint_is_an_error_not_a_crash(self):
        rep = inc.run_all([self.case], self.defaults, model="m:1", url="http://127.0.0.1:9")
        self.assertIn("no reachable", rep["cases"][0]["error"])
        self.assertFalse(rep["cases"][0]["ok_final"])


class CliTests(IsolatedTestCase):
    def test_exit_codes(self):
        self.assertEqual(quiet(run.main, ["incidents"]), 0)
        self.assertEqual(quiet(run.main, ["incidents", "--judge", "raw"]), 2)
        self.assertEqual(quiet(run.main, ["incidents", "--model", "m:1"]), 1)              # valodi modell --url nelkul
        self.assertEqual(quiet(run.main, ["incidents", "--only", "nincs-ilyen"]), 1)

    def test_known_override_replaces_the_set_config(self):
        with open(os.path.join(CASES, "_set.json"), encoding="utf-8") as f:
            known = json.load(f)["known"]
        known["noise"].append("\\| sshd-session \\| .*kex_exchange_identification")     # a szkenner-sor zaj lesz: az eset modellhivas nelkul kimarad
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "known.json")
            with open(p, "w", encoding="utf-8") as f:
                json.dump(known, f)
            self.assertEqual(quiet(run.main, ["incidents", "--only", "scanner-ssh-reset", "--known", p]), 2)
            self.assertEqual(quiet(run.main, ["incidents", "--only", "scanner-ssh-reset"]), 0)

    def test_json_and_baseline(self):
        with tempfile.TemporaryDirectory() as d:
            out = os.path.join(d, "r.json")
            self.assertEqual(quiet(run.main, ["incidents", "--json", out]), 0)
            with open(out, encoding="utf-8") as f:
                rep = json.load(f)
            self.assertEqual(rep["score"]["final"], rep["n"])
            worse = copy.deepcopy(rep)
            for c in worse["cases"]:
                c["ok_final"] = False
            with open(out, "w", encoding="utf-8") as f:
                json.dump(worse, f)
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                run.main(["incidents", "--baseline", out])
            self.assertIn("regressions vs baseline: none", buf.getvalue())


if __name__ == "__main__":
    unittest.main()
