"""Novelty noise reduction (docs/aiops-ujminta-zaj-javaslat.md): tracebacks, one-off info lines, per-source roll-up, finding store cap."""
import os
import sys
import unittest

from _base import IsolatedTestCase
from test_novelty import Base, dock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))
import novelty  # noqa: E402
from store import Store  # noqa: E402


def cand(tmpl, level="info", hits=3, source="docker", ident="app", host="h1"):
    return {"key": tmpl[:20], "source": source, "host": host, "ident": ident, "level": level, "tmpl": tmpl, "hits": hits}


class ReportableNew(IsolatedTestCase):
    def test_traceback_frames_are_not_findings_but_the_error_header_is(self):
        out = novelty.reportable_new([
            cand('  File "/usr/src/homeassistant/x.py", line <N>, in async_setup', level="err"),
            cand("Traceback (most recent call last):", level="err"),
            cand("During handling of the above exception, another exception occurred:", level="err"),
            cand("ERROR (MainThread) [custom_components.tuya_local.device] Failed to connect", level="err"),
        ])
        self.assertEqual([r["tmpl"] for r in out], ["ERROR (MainThread) [custom_components.tuya_local.device] Failed to connect"])

    def test_one_off_info_line_is_dropped_but_a_one_off_error_stays(self):
        out = novelty.reportable_new([cand("Adding Movie [x]", hits=1), cand("disk failed", level="err", hits=1),
                                      cand("notice once", level="notice", hits=1), cand("info twice", hits=2)])
        self.assertEqual(sorted(r["tmpl"] for r in out), ["disk failed", "info twice"])

    def test_many_info_patterns_of_one_source_become_one_summary(self):
        rs = [cand(f"Downloading Fanart for movie {i}", hits=2 + i, ident="radarr") for i in range(novelty.ROLLUP_OVER + 3)]
        rs += [cand("radarr crashed: exception", level="error", ident="radarr")]          # severe: stays single
        rs += [cand(f"other {i}", ident="sonarr") for i in range(novelty.ROLLUP_OVER)]   # at the limit: stay single
        out = novelty.reportable_new(rs)
        roll = [r for r in out if r["key"].startswith("rollup:")]
        self.assertEqual(len(roll), 1)
        self.assertEqual(roll[0]["ident"], "radarr")
        self.assertEqual(roll[0]["hits"], sum(2 + i for i in range(novelty.ROLLUP_OVER + 3)))
        self.assertIn(f"{novelty.ROLLUP_OVER + 3} new info patterns", roll[0]["tmpl"])
        self.assertIn("movie 7", roll[0]["tmpl"])                                          # the most frequent example first
        self.assertTrue(novelty.is_summary(roll[0]))
        self.assertIn("radarr crashed: exception", [r["tmpl"] for r in out])
        self.assertEqual(len([r for r in out if r["ident"] == "sonarr"]), novelty.ROLLUP_OVER)

    def test_rollup_key_is_stable_per_source(self):
        a = novelty.reportable_new([cand(f"x{i}", ident="radarr") for i in range(9)])[0]["key"]
        b = novelty.reportable_new([cand(f"y{i}", ident="radarr") for i in range(7)])[0]["key"]
        self.assertEqual(a, b)


class ScanIntegration(Base):
    def test_scan_applies_the_rules_and_still_learns_the_patterns(self):
        self.rows["docker"] = [dock("one off info line", 1), dock("Traceback (most recent call last):", 4)]
        self.run_steps(None, 0, 20)
        self.assertEqual(self.store.nov_findings("open"), [])
        self.assertEqual(self.store.nov_counts()["patterns"], 2)        # both patterns are learned: they will not be "new" later


class FindingStore(IsolatedTestCase):
    def setUp(self):
        self.s = Store(":memory:")

    def add(self, n, level, ts="2026-11-30T10:00:00Z"):
        self.s.nov_add_findings([{"ts": ts, "kind": "new", "key": f"{level}{i}", "source": "docker", "host": "h", "ident": "a",
                                  "level": level, "tmpl": "t", "hits": 2, "baseline": 0} for i in range(n)])

    def test_cap_drops_dismissed_then_info_and_keeps_severe(self):
        self.add(3, "err")
        self.add(4, "info")
        self.s.nov_dismiss_ids([r["id"] for r in self.s.nov_findings("open") if r["level"] == "info"][:2])
        self.s.nov_prune("2026-01-01T00:00:00Z", 1000, None, max_findings=4)
        left = self.s.nov_findings(None, limit=50)
        self.assertEqual(sorted(r["level"] for r in left), ["err", "err", "err", "info"])
        self.assertTrue(all(r["status"] == "open" for r in left))

    def test_old_info_findings_close_automatically_severe_ones_stay_open(self):
        self.add(2, "info", ts="2026-11-20T00:00:00Z")
        self.add(1, "warning", ts="2026-11-20T00:00:00Z")
        self.add(1, "info", ts="2026-11-29T00:00:00Z")
        n = self.s.nov_autodismiss("2026-11-23T00:00:00Z", novelty.SEVERE_LEVELS)
        self.assertEqual(n, 2)
        self.assertEqual(sorted(r["level"] for r in self.s.nov_findings("open")), ["info", "warning"])
        self.assertTrue(any("closed automatically" in a["detail"] for a in self.s.audit_list(10)))


class SummaryFindingApi(IsolatedTestCase):
    def test_no_detector_draft_from_a_summary_finding(self):
        from fastapi.testclient import TestClient
        import console
        import runtime
        rt = runtime.Runtime(Store())
        rt.bootstrap()
        rt.store.nov_add_findings([{"ts": "2026-11-30T10:00:00Z", "kind": "new", "key": "rollup:abc", "source": "docker", "host": "h",
                                    "ident": "radarr", "level": "info", "tmpl": "9 new info patterns ...", "hits": 30, "baseline": 0}])
        fid = rt.store.nov_findings("open")[0]["id"]
        c = TestClient(console.create_app(rt, tokens={"read": "r-token", "admin": "a-token"}))
        r = c.post(f"/api/v1/novelty/{fid}/detector-draft", headers={"Authorization": "Bearer r-token"})
        self.assertEqual(r.status_code, 422)
        self.assertIn("summary finding", r.text)


if __name__ == "__main__":
    unittest.main()
