"""2.1: ismetlodo incidensek (recurrence.py). Ugyanaz a riasztas egy meg nyitott incidensre: fold = nincs uj incidens (nincs modellhivas),
a korabbi idovonalara bejegyzes; link = uj incidens hivatkozassal; lezart korabbi: uj incidens hivatkozassal; barmilyen hiba: uj incidens."""
import json
import os
import sys
import unittest
from _base import IsolatedTestCase

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "src"))
os.environ.setdefault("KNOWN_FILE", os.path.join(HERE, "fixtures", "known.json"))

import aiops  # noqa: E402
import core  # noqa: E402
import jobs  # noqa: E402
import recurrence  # noqa: E402
import vlogs  # noqa: E402
from store import Store  # noqa: E402

P = "incident-2026-12-14T00:07:58Z"
KEY = "GapHomesrv3ImmichServer|homesrv3"
RK = recurrence.item_key({"key": KEY, "alert_labels": []})
NFS = recurrence.item_key({"key": "NFS|homenas2", "alert_labels": []})


class Recurrence(IsolatedTestCase):
    def setUp(self):
        self.saved = (vlogs.vl_query, vlogs.vl_insert)
        self.qs: list[str] = []
        self.inserted: list[dict] = []
        self.heads = [{"_time": "2026-12-14T00:07:58Z", "id": P, "recur_key": RK, "recur_keys": json.dumps([RK, NFS])},
                      {"_time": "2026-12-13T00:07:58Z", "id": "incident-2026-12-13T00:07:58Z", "recur_key": "Other|monitor=x"}]

        def fake_q(q, timeout=None, **kw):
            self.qs.append(q)
            return list(self.heads) if "kind:incident" in q and "recur_key:*" in q else []
        vlogs.vl_query = fake_q
        vlogs.vl_insert = lambda ev: self.inserted.extend(ev)
        self.store = Store()
        aiops.STORE = self.store
        core.CFG.update({"RECUR_MODE": "fold", "RECUR_WINDOW_D": 7, "CORRELATE_MODE": "off"})
        self.state = {"pending": [], "recent_alert_keys": {}, "incident_times": [], "alert_items": []}

    def tearDown(self):
        vlogs.vl_query, vlogs.vl_insert = self.saved

    def alert(self, key=KEY, text="Gap: homesrv3 / immich_server: 3 matching line(s) in 60 min"):
        aiops.queue_alert(self.state, core.utcnow(), key, text, [])

    def test_fold_into_open_incident(self):
        self.alert()
        self.assertEqual(self.state["pending"], [])                                   # nincs uj incidens, nincs modellhivas
        ev = self.store.inc_events(P)
        self.assertEqual([e["kind"] for e in ev], ["recurrence"])
        self.assertEqual(ev[0]["body"]["mode"], "fold")
        self.assertEqual(self.store.inc_recurrences([P])[P]["count"], 2)
        self.alert()
        self.assertEqual(self.store.inc_recurrences([P])[P]["count"], 3)
        self.assertEqual([e["kind"] for e in self.inserted], ["incident_recurrence"] * 2)
        self.assertEqual(self.inserted[-1]["occurrence"], "3")
        self.assertIn("_time:7d", self.qs[0])
        self.assertEqual(self.store.inc_meta([P]), {})                                 # az allapot nem valtozik (marad open)

    def test_acknowledged_parent_still_folds(self):
        self.store.inc_set_state(P, "acknowledged", "tester")
        self.alert()
        self.assertEqual(self.state["pending"], [])

    def test_resolved_parent_gives_new_linked_incident(self):
        self.store.inc_set_state(P, "resolved", "tester")
        self.alert()
        self.assertEqual(len(self.state["pending"]), 1)
        self.assertEqual(self.state["pending"][0]["recurs_of"], P)
        self.assertNotIn("recurrence", [e["kind"] for e in self.store.inc_events(P)])

    def test_link_mode_creates_incident_and_marks_parent(self):
        core.CFG["RECUR_MODE"] = "link"
        self.alert()
        self.assertEqual(self.state["pending"][0]["recurs_of"], P)
        self.assertEqual(self.store.inc_events(P)[-1]["body"]["mode"], "link")

    def test_off_mode_and_unknown_key_create_plain_incidents(self):
        core.CFG["RECUR_MODE"] = "off"
        self.alert()
        core.CFG["RECUR_MODE"] = "fold"
        self.alert(key="Other|x", text="something else")
        self.assertEqual(len(self.state["pending"]), 2)
        self.assertTrue(all("recurs_of" not in j for j in self.state["pending"]))
        self.assertEqual(self.state["pending"][1]["keys"], ["Other|root=x"])

    def test_correlated_incident_folds_only_if_every_key_is_known(self):
        aiops._make_incident_job(self.state, core.utcnow(), [
            {"key": KEY, "text": "a", "ts": 0, "cis": [], "alert_labels": [], "detector": None},
            {"key": "NFS|homenas2", "text": "b", "ts": 0, "cis": [], "alert_labels": [], "detector": None}])
        self.assertEqual(self.state["pending"], [])
        aiops._make_incident_job(self.state, core.utcnow(), [
            {"key": KEY, "text": "a", "ts": 0, "cis": [], "alert_labels": [], "detector": None},
            {"key": "Plex|homesrv3", "text": "c", "ts": 0, "cis": [], "alert_labels": [], "detector": None}])
        self.assertEqual(len(self.state["pending"]), 1)

    def test_lookup_failure_never_swallows_the_alert(self):
        def boom(q, timeout=None, **kw):
            raise OSError("down")
        vlogs.vl_query = boom
        self.alert()
        self.assertEqual(len(self.state["pending"]), 1)
        aiops.STORE = None                                                              # nincs tar (pl. --once): regi viselkedes
        vlogs.vl_query = lambda q, timeout=None, **kw: list(self.heads)
        self.alert()
        self.assertEqual(len(self.state["pending"]), 2)

    def test_head_carries_keys_and_link(self):
        res = {"kind": "incident", "summary": "s", "model": "m", "endpoint": "e", "window": "w", "all_clear": False, "issues": [],
               "dropped_known": 0, "secs": 1, "prompt_tokens": 1, "out_tokens": 1, "alert": "a", "alert_key": KEY,
               "recur_keys": [RK, NFS], "recurs_of": P}
        head = jobs.to_events(res)[0]
        self.assertEqual((head["alert_key"], head["recur_key"], json.loads(head["recur_keys"]), head["recurs_of"]), (KEY, RK, [RK, NFS], P))
        self.assertNotIn("recur_key", jobs.to_events(dict(res, recur_keys=[]))[0])

    def test_item_key_separates_kuma_monitors_and_hosts(self):
        kuma = lambda m: {"key": "KumaMonitorDown|", "alert_labels": [{"alertname": "KumaMonitorDown", "severity": "medium", "monitor": m}]}
        self.assertEqual(recurrence.item_key(kuma("Game")), "KumaMonitorDown|monitor=Game")
        self.assertNotEqual(recurrence.item_key(kuma("Game")), recurrence.item_key(kuma("Panel-GalayTab2")))
        j = {"key": "JournaldCritical|", "alert_labels": [{"alertname": "JournaldCritical", "host": "nihil", "SYSLOG_IDENTIFIER": "sshd-session"},
                                                         {"alertname": "JournaldCritical", "host": "homesrv3", "SYSLOG_IDENTIFIER": "kernel"}]}
        self.assertEqual(recurrence.item_key(j), "JournaldCritical|SYSLOG_IDENTIFIER=kernel,SYSLOG_IDENTIFIER=sshd-session,host=homesrv3,host=nihil")
        self.assertEqual(recurrence.item_key({"key": "NFS|homenas2", "alert_labels": []}), "NFS|root=homenas2")

    def test_other_kuma_monitor_does_not_fold(self):
        self.heads = [{"_time": "2026-12-15T00:55:49Z", "id": P, "recur_key": "KumaMonitorDown|monitor=Game"}]
        aiops.queue_alert(self.state, core.utcnow(), "KumaMonitorDown|", "tablet down",
                          [{"alertname": "KumaMonitorDown", "monitor": "Panel-GalayTab2"}])
        self.assertEqual(len(self.state["pending"]), 1)
        aiops.queue_alert(self.state, core.utcnow(), "KumaMonitorDown|", "game down", [{"alertname": "KumaMonitorDown", "monitor": "Game"}])
        self.assertEqual(len(self.state["pending"]), 1)                                  # ugyanaz a monitor: osszevonva

    def test_decide(self):
        self.assertEqual(recurrence.decide("fold", None, None), "new")
        self.assertEqual(recurrence.decide("off", {"id": P}, "open"), "new")
        self.assertEqual(recurrence.decide("fold", {"id": P}, "resolved"), "reopened")
        self.assertEqual(recurrence.decide("link", {"id": P}, "acknowledged"), "link")


class ConsoleView(IsolatedTestCase):
    def setUp(self):
        import console
        import runtime
        from fastapi.testclient import TestClient
        self.saved = vlogs.vl_query
        head = {"_time": "2026-12-14T00:07:58Z", "id": P, "_msg": "[AI incident] s", "alert": "a", "max_severity": "low", "issue_count": "0",
                "alert_key": KEY, "recur_key": RK, "recurs_of": "incident-2026-12-10T00:08:28Z"}
        vlogs.vl_query = lambda q, timeout=None, **kw: [head] if "kind:incident" in q else []
        self.rt = runtime.Runtime(Store())
        self.rt.bootstrap()
        self.c = TestClient(console.create_app(self.rt, tokens={"read": "r-token-0123456789-0123456789-0123"}))
        self.h = {"Authorization": "Bearer r-token-0123456789-0123456789-0123"}

    def tearDown(self):
        vlogs.vl_query = self.saved

    def test_list_and_detail_show_occurrences(self):
        j = self.c.get("/api/v1/incidents", headers=self.h).json()[0]
        self.assertEqual((j["occurrences"], j["last_occurrence"], j["recurs_of"]), (1, None, "incident-2026-12-10T00:08:28Z"))
        recurrence.record(self.rt.store, P, KEY, "again", "fold")
        j = self.c.get("/api/v1/incidents", headers=self.h).json()[0]
        self.assertEqual(j["occurrences"], 2)
        self.assertTrue(j["last_occurrence"])
        d = self.c.get(f"/api/v1/incidents/{P}", headers=self.h).json()
        self.assertEqual((d["occurrences"], d["events"][0]["kind"]), (2, "recurrence"))


if __name__ == "__main__":
    unittest.main()
