"""Hosszu szabalyproba (72 / 168 ora): napi darabokban, egyszerre csak egy fut (2026-12-21: egy 7 napos lekerdezes 30 s-ig foglalta a
VictoriaLogs ket helyenek egyiket, es kozben egy riasztasi szabaly 503-at kapott)."""
import datetime as dt
import os
import sys
import threading
import time
import unittest

from _base import IsolatedTestCase

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))

import prefilter  # noqa: E402
import runtime  # noqa: E402
from store import Store  # noqa: E402

UTC = dt.timezone.utc
END = dt.datetime(2026, 12, 21, 12, 0, 0, tzinfo=UTC)
EMPTY = {"a": [], "b": [], "c": [], "e": [], "d": []}


def row(msg, hits, first, last, host="h1"):
    return {"host": host, "appname": "app", "severity": "err", "_msg": msg, "hits": str(hits), "first": first, "last": last}


class CollectDaysTests(IsolatedTestCase):
    def setUp(self):
        self.calls = []
        self.answers = []
        saved = prefilter.collect
        self.addCleanup(setattr, prefilter, "collect", saved)

        def fake(a, b):
            self.calls.append((a, b))
            return dict(EMPTY, **(self.answers.pop(0) if self.answers else {}))
        prefilter.collect = fake

    def test_a_day_or_less_is_one_query(self):
        prefilter.collect_days(END - dt.timedelta(hours=24), END)
        self.assertEqual(self.calls, [(END - dt.timedelta(hours=24), END)])

    def test_long_window_is_read_in_adjacent_pieces_of_at_most_a_day(self):
        start = END - dt.timedelta(hours=54)
        prefilter.collect_days(start, END)
        self.assertEqual(len(self.calls), 3)
        self.assertEqual((self.calls[0][0], self.calls[-1][1]), (start, END))
        for a, b in self.calls:
            self.assertLessEqual(b - a, dt.timedelta(hours=24))
        for (_, b), (a, _) in zip(self.calls, self.calls[1:]):
            # a LogsQL [a, b] mindket vege beleszamit, masodpercre: a kozos masodperc ketszer szamolna
            self.assertEqual(a - b, dt.timedelta(seconds=1))

    def test_the_same_pattern_is_summed_over_the_days(self):
        self.answers = [{"a": [row("x", 3, "2026-12-19T13:00:00Z", "2026-12-20T01:00:00Z")]},
                        {"a": [row("y", 9, "2026-12-20T13:00:00Z", "2026-12-20T14:00:00Z"),
                               row("x", 4, "2026-12-20T15:00:00Z", "2026-12-21T02:00:00Z"),
                               row("x", 1, "2026-12-20T16:00:00Z", "2026-12-20T16:00:00Z", host="h2")]}]
        got = prefilter.collect_days(END - dt.timedelta(hours=48), END)["a"]
        self.assertEqual([(r["_msg"], r["host"], int(r["hits"])) for r in got], [("y", "h1", 9), ("x", "h1", 7), ("x", "h2", 1)])
        self.assertEqual((got[1]["first"], got[1]["last"]), ("2026-12-19T13:00:00Z", "2026-12-21T02:00:00Z"))

    def test_merged_sections_keep_the_limits_of_a_single_query(self):
        day = lambda k: {"a": [row(f"{k}-{i}", 100 - i, "", "") for i in range(60)]}  # noqa: E731
        self.answers = [day("p"), day("q")]
        self.assertEqual(len(prefilter.collect_days(END - dt.timedelta(hours=48), END)["a"]), prefilter.COLLECT_LIMITS["a"])

    def test_events_are_the_latest_ones_in_time_order(self):
        ev = lambda d: {"c": [{"_time": f"2026-12-{d}T{h:02}:00:00Z", "appname": "kuma", "_msg": "down"} for h in range(12)]}  # noqa: E731
        self.answers = [ev(20), ev(21)]
        got = prefilter.collect_days(END - dt.timedelta(hours=48), END)["c"]
        self.assertEqual([x["_time"] for x in got], [f"2026-12-21T{h:02}:00:00Z" for h in range(12)])


class RawRowsTests(IsolatedTestCase):
    def setUp(self):
        self.rt = runtime.Runtime(Store())
        saved = prefilter.collect
        self.addCleanup(setattr, prefilter, "collect", saved)

    def test_a_week_never_becomes_one_long_query(self):
        spans = []
        prefilter.collect = lambda a, b: spans.append(b - a) or dict(EMPTY)
        self.rt.raw_rows(168)
        self.assertEqual(len(spans), 7)
        self.assertLessEqual(max(spans), dt.timedelta(hours=24))

    def test_parallel_requests_run_one_at_a_time_and_share_the_result(self):
        active, peak, calls, lock = [0], [0], [], threading.Lock()

        def slow(a, b):
            with lock:
                active[0] += 1
                peak[0] = max(peak[0], active[0])
                calls.append(1)
            time.sleep(0.05)
            with lock:
                active[0] -= 1
            return dict(EMPTY)
        prefilter.collect = slow
        ts = [threading.Thread(target=self.rt.raw_rows, args=(h,)) for h in (24, 24, 12)]
        for t in ts:
            t.start()
        for t in ts:
            t.join(5)
        self.assertEqual(peak[0], 1)
        self.assertEqual(len(calls), 2)   # a masodik 24 oras keres az elso eredmenyet kapja

    def test_waiting_too_long_is_an_error_not_a_hang(self):
        entered, release = threading.Event(), threading.Event()

        def stuck(a, b):
            entered.set()
            release.wait(5)
            return dict(EMPTY)
        prefilter.collect = stuck
        saved = runtime.RAW_WAIT_S
        self.addCleanup(setattr, runtime, "RAW_WAIT_S", saved)
        runtime.RAW_WAIT_S = 0.05
        t = threading.Thread(target=self.rt.raw_rows, args=(24,))
        t.start()
        try:
            self.assertTrue(entered.wait(5))
            with self.assertRaises(OSError):      # a vegpont ebbol 502-t ad
                self.rt.raw_rows(72)
        finally:
            release.set()
            t.join(5)

    def test_a_failed_query_releases_the_next_one(self):
        def boom(a, b):
            raise OSError("VL down")
        prefilter.collect = boom
        with self.assertRaises(OSError):
            self.rt.raw_rows(24)
        prefilter.collect = lambda a, b: dict(EMPTY)
        self.assertEqual(self.rt.raw_rows(24), EMPTY)


if __name__ == "__main__":
    unittest.main()
