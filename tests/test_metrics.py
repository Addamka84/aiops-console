"""P1/4: the Prometheus text output, label discipline, the /metrics endpoint and the main measurement points."""
import datetime as dt
import os
import re
import sys
import unittest
from unittest import mock

from _base import IsolatedTestCase

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))
from fastapi.testclient import TestClient  # noqa: E402

import aiops  # noqa: E402
import core  # noqa: E402
import jobs  # noqa: E402
import llm  # noqa: E402
import vlogs  # noqa: E402
import console  # noqa: E402
import metrics  # noqa: E402
import rulesync  # noqa: E402
import runtime  # noqa: E402
from store import Store  # noqa: E402

# One sample line of the 0.0.4 text format: name, optional {label="value",...}, a number.
SAMPLE = re.compile(r'^[a-zA-Z_:][a-zA-Z0-9_:]*(\{([a-zA-Z_][a-zA-Z0-9_]*="([^"\\\n]|\\.)*",?)*\})? (-?[0-9.e+-]+|\+Inf|-Inf|NaN)$')


def check_format(tc, text):
    """Every line is a HELP, a TYPE or a well-formed sample; every sample belongs to the family declared before it."""
    tc.assertTrue(text.endswith("\n"))
    family = None
    for line in text.splitlines():
        if line.startswith("# HELP "):
            continue
        if line.startswith("# TYPE "):
            family = line.split()[2]
            tc.assertIn(line.split()[3], ("counter", "gauge", "histogram"))
            continue
        tc.assertRegex(line, SAMPLE)
        tc.assertTrue(line.startswith(family), f"{line!r} outside its family {family!r}")


class Format(IsolatedTestCase):
    def test_counter_gauge_histogram_text(self):
        c = metrics.Counter("t_events_total", "Events.", ("kind",), {"kind": ("a", "b")}, register=False)
        c.inc(kind="a")
        c.inc(2, kind="a")
        self.assertEqual(c.value(kind="a"), 3)
        self.assertEqual(c._lines(), ['t_events_total{kind="a"} 3'])
        g = metrics.Gauge("t_level", "Level.", register=False)
        g.set(1.5)
        self.assertEqual(g._lines(), ["t_level 1.5"])
        h = metrics.Histogram("t_secs", "Secs.", buckets=(1, 10), register=False)
        for v in (0.5, 5, 50):
            h.observe(v)
        self.assertEqual(h._lines(), ['t_secs_bucket{le="1"} 1', 't_secs_bucket{le="10"} 2', 't_secs_bucket{le="+Inf"} 3',
                                      "t_secs_sum 55.5", "t_secs_count 3"])

    def test_label_values_are_escaped(self):
        c = metrics.Counter("t_esc_total", "Help with \\ and\nnewline.", ("v",), register=False)
        c.inc(v='a"b\\c\nd')
        self.assertEqual(c._lines(), ['t_esc_total{v="a\\"b\\\\c\\nd"} 1'])

    def test_counter_never_goes_down_and_labels_must_match(self):
        c = metrics.Counter("t_strict_total", "x", ("a",), register=False)
        with self.assertRaises(ValueError):
            c.inc(-1, a="x")
        with self.assertRaises(ValueError):
            c.inc(b="x")

    def test_unknown_label_value_folds_into_other(self):
        c = metrics.Counter("t_allowed_total", "x", ("reason",), {"reason": ("repeat",)}, register=False)
        c.inc(reason="repeat")
        c.inc(reason="some alert text that must never become a label")
        self.assertEqual(c.value(reason="other"), 1)
        self.assertEqual(len(c._series), 2)

    def test_series_cap_stops_cardinality_growth(self):
        c = metrics.Counter("t_cap_total", "x", ("model",), max_series=3, register=False)
        for i in range(100):
            c.inc(model=f"m{i}")
        self.assertLessEqual(len(c._series), 4)       # 3 real + "other"
        self.assertEqual(c.value(model="other"), 97)

    def test_long_label_value_is_cut(self):
        c = metrics.Counter("t_long_total", "x", ("model",), register=False)
        c.inc(model="x" * 500)
        (key,) = c._series
        self.assertEqual(len(key[0]), metrics.MAX_LABEL_LEN)

    def test_full_render_is_valid_and_has_runtime_gauges(self):
        aiops.STATUS["pending"] = 4
        aiops.STATUS["endpoints"] = [{"url": "http://192.0.2.10:11434", "state": "up"}, {"url": "http://192.0.2.11:11434", "state": "down"}]
        rulesync.STATE.update({"state": "ok", "rev": 7, "applied_rev": 7, "rules": 16})
        text = metrics.render()
        check_format(self, text)
        self.assertIn(f'aiops_build_info{{version="{aiops.__version__}"}} 1', text)
        self.assertIn("aiops_pending_jobs 4", text)
        self.assertIn('aiops_llm_endpoints{state="up"} 1', text)
        self.assertIn('aiops_rules_sync_state{state="ok"} 1', text)
        self.assertIn('aiops_rules_revision{which="applied"} 7', text)
        self.assertNotIn("192.0.2.", text)             # endpoint URLs never become labels


class Endpoint(IsolatedTestCase):
    TOK = {"read": "r-token-0123456789-0123456789-0123", "admin": "a-token-0123456789-0123456789-0123",
           "metrics": "m-token-0123456789-0123456789-0123"}

    def setUp(self):
        rt = runtime.Runtime(Store())
        rt.bootstrap()
        self.c = TestClient(console.create_app(rt, tokens=dict(self.TOK)))

    def test_needs_a_read_token(self):
        self.assertEqual(self.c.get("/metrics").status_code, 401)
        r = self.c.get("/metrics", headers={"Authorization": f"Bearer {self.TOK['read']}"})
        self.assertEqual(r.status_code, 200)
        self.assertTrue(r.headers["content-type"].startswith("text/plain; version=0.0.4"))
        check_format(self, r.text)

    def test_metrics_token_opens_only_metrics(self):
        m = {"Authorization": f"Bearer {self.TOK['metrics']}"}
        self.assertEqual(self.c.get("/metrics", headers=m).status_code, 200)
        self.assertEqual(self.c.get("/api/v1/status", headers=m).status_code, 401)
        self.assertEqual(self.c.post("/api/v1/proposals", headers=m, json={"key": "known", "content": {}}).status_code, 401)
        self.assertEqual(self.c.get("/metrics", headers={"Authorization": "Bearer wrong-token"}).status_code, 401)

    def test_http_requests_are_counted_by_route_template(self):
        before = metrics.HTTP_REQUESTS.value(route="/api/v1/config/{key}", method="GET", status="4xx")
        self.c.get("/api/v1/config/nope", headers={"Authorization": f"Bearer {self.TOK['read']}"})
        self.assertEqual(metrics.HTTP_REQUESTS.value(route="/api/v1/config/{key}", method="GET", status="4xx"), before + 1)
        before = metrics.HTTP_REQUESTS.value(route="unmatched", method="GET", status="4xx")
        self.c.get("/no/such/path/123")
        self.assertEqual(metrics.HTTP_REQUESTS.value(route="unmatched", method="GET", status="4xx"), before + 1)


class MeasurementPoints(IsolatedTestCase):
    def test_model_call_counts_outcome_duration_and_tokens(self):
        core.CFG["MODEL"] = "m-test"
        ok0, err0 = metrics.LLM_REQUESTS.value(model="m-test", outcome="ok"), metrics.LLM_REQUESTS.value(model="m-test", outcome="error")
        tok0, n0 = metrics.LLM_TOKENS.value(model="m-test", direction="prompt"), metrics.LLM_DURATION.count(model="m-test")
        with mock.patch.object(llm, "_chat", return_value={"message": {"content": "{}"}, "prompt_eval_count": 120, "eval_count": 30}):
            llm.ollama_chat("http://192.0.2.10:11434", "s", "u")
        with mock.patch.object(llm, "_chat", side_effect=llm.OllamaError("down")):
            with self.assertRaises(llm.OllamaError):
                llm.ollama_chat("http://192.0.2.10:11434", "s", "u")
        self.assertEqual(metrics.LLM_REQUESTS.value(model="m-test", outcome="ok"), ok0 + 1)
        self.assertEqual(metrics.LLM_REQUESTS.value(model="m-test", outcome="error"), err0 + 1)
        self.assertEqual(metrics.LLM_TOKENS.value(model="m-test", direction="prompt"), tok0 + 120)
        self.assertEqual(metrics.LLM_DURATION.count(model="m-test"), n0 + 2)

    def test_vl_errors_are_counted_and_raised(self):
        core.CFG["VL_URL"] = "http://127.0.0.1:9"
        e0 = metrics.VL_REQUESTS.value(op="query", outcome="error")
        with mock.patch("urllib.request.urlopen", side_effect=OSError("refused")):
            with self.assertRaises(OSError):
                vlogs.vl_query("*")
        self.assertEqual(metrics.VL_REQUESTS.value(op="query", outcome="error"), e0 + 1)

    def test_run_job_counts_live_jobs_not_replays(self):
        job = {"kind": "digest", "window_from": "2026-11-30T00:00:00Z", "window_to": "2026-11-30T01:00:00Z"}
        r0 = metrics.JOBS.value(kind="digest", outcome="retry")
        with mock.patch.object(jobs, "_run_job", return_value="retry"):
            self.assertEqual(jobs.run_job(job, None, None), "retry")
            jobs.run_job(job, None, None, replay=True)
        self.assertEqual(metrics.JOBS.value(kind="digest", outcome="retry"), r0 + 1)
        s0, d0 = metrics.JOBS.value(kind="digest", outcome="skipped"), metrics.JOBS.value(kind="digest", outcome="done")
        with mock.patch.object(jobs, "_run_job", return_value="skipped"):
            self.assertEqual(jobs.run_job(job, None, None), "done")      # callers still see "done"
        self.assertEqual(metrics.JOBS.value(kind="digest", outcome="skipped"), s0 + 1)
        self.assertEqual(metrics.JOBS.value(kind="digest", outcome="done"), d0)

    def test_alert_suppression_reasons(self):
        now = dt.datetime(2026, 11, 30, 12, tzinfo=dt.timezone.utc)
        state = {"last_alert_ts": "2026-11-30T11:00:00.000000Z", "recent_alert_keys": {"A|h": __import__("time").time()},
                 "incident_times": [], "pending": [], "alert_firings": {}}
        rows = [{"_time": "2026-11-30T11:30:00Z", "alertname": "A", "alert_root": "h", "alerts": "[]", "_msg": "A on h"}]
        rec0, rep0 = metrics.ALERTS_RECEIVED.value(), metrics.ALERTS_SUPPRESSED.value(reason="repeat")
        with mock.patch.object(vlogs, "vl_query", return_value=rows), mock.patch.object(aiops, "in_maintenance", return_value=None):
            aiops.poll_incidents(state, now, None)
        self.assertEqual(metrics.ALERTS_RECEIVED.value(), rec0 + 1)
        self.assertEqual(metrics.ALERTS_SUPPRESSED.value(reason="repeat"), rep0 + 1)


if __name__ == "__main__":
    unittest.main()
