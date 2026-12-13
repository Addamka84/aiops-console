"""2.1: uzemeltetesi trendek (GET /api/v1/stats/trends): MTTA/MTTR, zajarany, javaslat-elfogadas."""
import datetime as dt
import json
import os
import sys
import unittest
from _base import IsolatedTestCase

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "src"))
os.environ.setdefault("KNOWN_FILE", os.path.join(HERE, "fixtures", "known.json"))

import vlogs  # noqa: E402
import console  # noqa: E402
import runtime  # noqa: E402
import store as store_mod  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from store import Store  # noqa: E402


def iso(t):
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


class TrendsTests(IsolatedTestCase):
    R = {"Authorization": "Bearer r-token"}

    def setUp(self):
        self.saved, self.saved_now = vlogs.vl_query, store_mod.now_iso
        now = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
        self.t0 = now - dt.timedelta(days=2, hours=3)
        self.ids = ["incident-" + iso(self.t0 + dt.timedelta(minutes=i)) for i in range(4)]
        self.old = "incident-" + iso(now - dt.timedelta(days=60))
        heads = [{"_time": i[len("incident-"):], "id": i} for i in self.ids + [self.old]]
        runs = [{"_time": iso(now - dt.timedelta(days=1)), "stats": json.dumps({"window_lines": 1000, "candidate_lines": 200, "noise_lines": 150,
                                                                             "known_lines": 10, "snoozed_lines": 0, "kept_lines": 40})},
                {"_time": iso(now), "stats": "{}"}]

        def fake(q, timeout=None, **kw):
            if "kind:incident" in q:
                return list(heads)
            if "kind:digest" in q:
                return list(runs)
            return []
        vlogs.vl_query = fake
        self.rt = runtime.Runtime(Store())
        self.rt.bootstrap()
        self.st = self.rt.store
        self.c = TestClient(console.create_app(self.rt, tokens={"read": "r-token"}))

    def tearDown(self):
        vlogs.vl_query = self.saved
        store_mod.now_iso = self.saved_now

    def at(self, minutes_after_t0):
        """A store ido-belyege: az incidens(ek) utan ennyi perccel."""
        store_mod.now_iso = lambda: iso(self.t0 + dt.timedelta(minutes=minutes_after_t0))

    def test_mtta_mttr_and_bulk_excluded(self):
        a, b, c, d = self.ids
        self.at(10); self.st.inc_set_state(a, "acknowledged", "op")
        self.at(70); self.st.inc_set_state(a, "resolved", "op")
        self.at(31); self.st.inc_set_state(b, "resolved", "op")               # nyugtazas nelkul lezarva: az MTTA is ez
        self.at(600); self.st.inc_set_state_bulk([c], "resolved", "op")        # tomeges: nem szamit a mediánba
        self.at(5); self.st.inc_set_state(self.old, "resolved", "op")
        j = self.c.get("/api/v1/stats/trends?days=30", headers=self.R).json()
        t = j["totals"]
        self.assertEqual((j["bucket"], t["incidents"], t["acked"], t["resolved"], t["bulk"]), ("day", 4, 3, 3, 1))
        self.assertEqual((t["mtta_n"], t["mttr_n"]), (2, 2))
        self.assertEqual(t["mtta_min"], 30.0)                  # (10, 30) -> felso median
        self.assertEqual(t["mttr_min"], 70.0)                  # (70, 30)
        day = [x for x in j["buckets"] if x["incidents"]]
        self.assertEqual(len(day), 1)
        self.assertEqual(day[0]["start"], self.t0.date().isoformat())
        self.assertEqual(j["noise"], [{"time": j["noise"][0]["time"], "window_lines": 1000, "candidate_lines": 200, "noise_lines": 150,
                                       "known_lines": 10, "snoozed_lines": 0, "kept_lines": 40}])

    def test_reopen_cancels_resolve_and_proposals_are_counted(self):
        a = self.ids[0]
        self.at(10); self.st.inc_set_state(a, "resolved", "op")
        self.at(20); self.st.inc_set_state(a, "open", "op")
        self.st.add_proposal("known", {"rules": []}, "supervisor", "x", 1)
        j = self.c.get("/api/v1/stats/trends?days=90", headers=self.R).json()
        self.assertEqual(j["bucket"], "week")
        self.assertEqual((j["totals"]["acked"], j["totals"]["resolved"], j["totals"]["mtta_min"]), (1, 0, 10.0))
        self.assertEqual(sum(x["proposals"] for x in j["buckets"]), 1)
        self.assertEqual(sum(x["pending"] for x in j["buckets"]), 1)
        self.assertEqual(sum(x["incidents"] for x in j["buckets"]), 5)    # a 60 napos is benne a 90 napos nezetben
        self.assertTrue(all(dt.date.fromisoformat(x["start"]).weekday() == 0 for x in j["buckets"]))

    def test_validation(self):
        self.assertEqual(self.c.get("/api/v1/stats/trends?days=3", headers=self.R).status_code, 422)
        self.assertEqual(self.c.get("/api/v1/stats/trends").status_code, 401)


if __name__ == "__main__":
    unittest.main()
