"""Detector phase-out, step 6: the evidence lines and the severity cap of a rule alert come from the 'rules' config (no detector needed)."""
import datetime as dt
import os
import sys
import unittest

from _base import IsolatedTestCase

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))
import knownrules  # noqa: E402
import guards  # noqa: E402
import alertev  # noqa: E402
import core  # noqa: E402
import vlogs  # noqa: E402
import rules  # noqa: E402
import runtime  # noqa: E402
from store import Store  # noqa: E402

T0 = dt.datetime(2026, 12, 1, 12, tzinfo=dt.timezone.utc)
T1 = T0 + dt.timedelta(hours=1)
GAP = {"id": "GapAdguardUpstreamFailed", "kind": "count", "query": 'host:=homesrv appname:=adguard-adguardhome-1 "exchange failed upstream"',
       "group_by": ["host"], "severity": "medium", "interval_min": 5, "window_min": 60}
NFS = {"id": "NFSServerNotResponding", "kind": "raw", "severity": "critical",
       "expr": '"not responding" nfs -pipeline:docker | stats count() as hits', "evidence": '"not responding" nfs -pipeline:docker'}
JC = {"id": "JournaldCritical", "kind": "raw", "severity": "medium", "expr": "PRIORITY:in(0,1,2,3) | stats count() as hits"}


def known(noise=()):
    return knownrules.Known(data={"noise": list(noise), "known_issues": [], "context": []})


class Base(IsolatedTestCase):
    def setUp(self):
        core.RULES = {r["id"]: rules.full(r) for r in (GAP, NFS, JC)}
        self.queries = []
        self.rows = [{"host": "homesrv", "appname": "adguard-adguardhome-1", "_msg": "[error] dnsproxy: exchange failed upstream=<N>", "hits": "3"}]
        self._q = vlogs.vl_query

        def fake(q, timeout=None, **kw):
            self.queries.append(q)
            return list(self.rows)
        vlogs.vl_query = fake

    def tearDown(self):
        vlogs.vl_query = self._q


class Evidence(Base):
    def test_count_rule_alert_gets_the_lines_of_its_filter_narrowed_to_the_alert_labels(self):
        job = {"alert_labels": [{"alertname": "GapAdguardUpstreamFailed", "host": "homesrv", "severity": "medium"}]}
        ev = alertev.item_evidence(job, known(), T0, T1)
        self.assertEqual(ev["total"], 3)
        self.assertEqual(ev["kept"], ["homesrv | adguard-adguardhome-1 | 3x | [error] dnsproxy: exchange failed upstream=<N>"])
        self.assertIn(GAP["query"], self.queries[0])
        self.assertIn('host:"homesrv"', self.queries[0])                 # the group_by label narrows the evidence
        self.assertIn("_time:[2026-12-01T12:00:00Z, 2026-12-01T13:00:00Z]", self.queries[0])

    def test_raw_rule_uses_its_evidence_field(self):
        job = {"alert_labels": [{"alertname": "NFSServerNotResponding", "root": "192.0.2.4", "host": "homesrv3"}]}
        alertev.item_evidence(job, known(), T0, T1)
        self.assertIn(NFS["evidence"], self.queries[0])

    def test_noise_rules_still_apply_and_an_all_noise_alert_is_skipped(self):
        job = {"alert_labels": [{"alertname": "GapAdguardUpstreamFailed", "host": "homesrv"}]}
        ev = alertev.alert_evidence(job, known(noise=["exchange failed upstream"]), T0, T1)
        self.assertEqual((ev["kept"], ev["total"]), ([], 3))              # empty 'kept' with lines = the incident is skipped (run_job)

    def test_replayed_detector_job_from_before_alpha49_still_gets_its_evidence(self):
        job = {"detector": {"id": "gap", "query": GAP["query"], "mode": "count", "group": {"host": "homesrv"}, "window_min": 60}}
        ev = alertev.item_evidence(job, known(), T0, T1)
        self.assertEqual(ev["total"], 3)
        self.assertIn(GAP["query"], self.queries[0])
        self.assertIn('host:"homesrv"', self.queries[0])
        self.assertIsNone(alertev.item_evidence({"detector": {"id": "s", "query": "x", "mode": "absent"}}, known(), T0, T1))

    def test_no_evidence_for_unknown_disabled_or_filterless_rules(self):
        core.RULES["GapAdguardUpstreamFailed"] = dict(core.RULES["GapAdguardUpstreamFailed"], enabled=False)
        for lab in ({"alertname": "Unknown"}, {"alertname": "GapAdguardUpstreamFailed", "host": "homesrv"}, {"alertname": "KumaSomething"}):
            self.assertIsNone(alertev.item_evidence({"alert_labels": [lab]}, known(), T0, T1), lab)
        self.assertEqual(self.queries, [])

    def test_unsafe_label_value_is_not_used_as_a_filter(self):
        job = {"alert_labels": [{"alertname": "GapAdguardUpstreamFailed", "host": 'h" OR *'}]}
        alertev.item_evidence(job, known(), T0, T1)
        self.assertNotIn("OR *", self.queries[0])

    def test_query_failure_returns_none(self):
        def boom(q, timeout=None, **kw):
            raise OSError("vl down")
        vlogs.vl_query = boom
        self.assertIsNone(alertev.item_evidence({"alert_labels": [{"alertname": "GapAdguardUpstreamFailed", "host": "homesrv"}]}, known(), T0, T1))


class SeverityCap(Base):
    def test_count_rule_caps_at_its_configured_severity(self):
        self.assertEqual(guards.detector_cap({"alert_labels": [{"alertname": "GapAdguardUpstreamFailed"}]}), "medium")

    def test_raw_rules_have_no_cap(self):
        self.assertIsNone(guards.detector_cap({"alert_labels": [{"alertname": "JournaldCritical"}]}))
        self.assertIsNone(guards.detector_cap({"alert_labels": [{"alertname": "NFSServerNotResponding"}]}))

    def test_bundle_needs_a_cap_source_for_every_item(self):
        both = {"items": [{"alert_labels": [{"alertname": "GapAdguardUpstreamFailed"}]}, {"alert_labels": [{"alertname": "JournaldCritical"}]}]}
        self.assertIsNone(guards.detector_cap(both))
        core.RULES["Other"] = rules.full(dict(GAP, id="Other", severity="high"))
        two = {"items": [{"alert_labels": [{"alertname": "GapAdguardUpstreamFailed"}]}, {"alert_labels": [{"alertname": "Other"}]}]}
        self.assertEqual(guards.detector_cap(two), "high")

    def test_old_detector_jobs_keep_their_cap(self):
        self.assertEqual(guards.detector_cap({"detector": {"severity": "low"}}), "low")


class RuntimeLoads(IsolatedTestCase):
    def test_runtime_fills_rules_from_the_store(self):
        rt = runtime.Runtime(Store())
        rt.bootstrap()
        rt.store.put("rules", {"rules": [GAP]}, "admin", "t")
        rt.changed()
        rt.get_known()
        self.assertIn("GapAdguardUpstreamFailed", core.RULES)
        self.assertEqual(core.RULES["GapAdguardUpstreamFailed"]["kind"], "count")


if __name__ == "__main__":
    unittest.main()
