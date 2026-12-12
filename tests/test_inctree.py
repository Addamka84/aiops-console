"""2.1: incidens-eletut fa (inctree.py) es a GET /api/v1/incidents/{id}/tree vegpont."""
import json
import os
import sys
import unittest
from _base import IsolatedTestCase

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "src"))
os.environ.setdefault("KNOWN_FILE", os.path.join(HERE, "fixtures", "known.json"))

import inctree  # noqa: E402
import topology  # noqa: E402
import vlogs  # noqa: E402
import console  # noqa: E402
import runtime  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from store import Store  # noqa: E402

DOC = {"assets": [
    {"id": "router", "kind": "network", "ip": "192.0.2.1", "role": "router"},
    {"id": "homenas2", "kind": "host", "ip": "192.0.2.172", "name": "homenas2", "depends_on": [{"id": "router", "type": "network"}]},
    {"id": "homesrv3", "kind": "host", "ip": "192.0.2.125", "depends_on": [{"id": "router", "type": "network"}, {"id": "homenas2", "type": "storage"}]},
    {"id": "plex", "kind": "container", "runs_on": "homesrv3", "depends_on": [{"id": "homenas2", "type": "storage"}]},
    {"id": "sonarr", "kind": "container", "runs_on": "homesrv3", "depends_on": [{"id": "homenas2", "type": "storage"}]},
    {"id": "nihil", "kind": "host", "ip": "198.51.100.7"},
]}

NFS = "[FIRING] NFSServerNotResponding x1 NFS server 192.0.2.172 not responding (homesrv3)"
PLEX = "[FIRING] KumaMonitorDown x1 Uptime Kuma: plex LE ALLT"


class BuildTests(IsolatedTestCase):
    def setUp(self):
        self.t = topology.Topology(DOC)

    def test_root_alerts_issues_and_impacted(self):
        tr = inctree.build(self.t, [NFS, PLEX, "[FIRING] Something without a known name"],
                           [{"title": "NAS unreachable", "severity": "high", "hosts": ["homenas2"]},
                            {"title": "Game server restart", "severity": "low", "hosts": ["nihil"]}], "homenas2")
        by = {n["id"]: n for n in tr["nodes"]}
        self.assertEqual(tr["root"], "homenas2")
        self.assertEqual(tr["nodes"][0]["id"], "homenas2")                     # a gyoker elol, felso szinten
        self.assertEqual((by["homenas2"]["role"], by["homenas2"]["depth"]), ("root", 0))
        self.assertEqual(by["homenas2"]["alerts"], [NFS])                      # a riasztas az elso megnevezett eszkozhoz
        self.assertEqual(by["homenas2"]["issues"], [{"title": "NAS unreachable", "severity": "high"}])
        self.assertEqual((by["homesrv3"]["role"], by["homesrv3"]["parent"]), ("alert", "homenas2"))
        self.assertEqual((by["plex"]["role"], by["plex"]["parent"]), ("alert", "homesrv3"))   # a legkozelebbi felsobb csomopont
        self.assertEqual((by["sonarr"]["role"], by["sonarr"]["parent"]), ("impacted", "homesrv3"))  # fugg a gyokertol, riasztas nelkul
        self.assertEqual((by["nihil"]["role"], by["nihil"]["parent"], by["nihil"]["depth"]), ("issue", None, 0))   # fuggetlen eredet
        self.assertNotIn("router", by)                                         # a gyoker felett nem kerul be
        self.assertEqual(tr["unmatched_alerts"], ["[FIRING] Something without a known name"])
        ids = [n["id"] for n in tr["nodes"]]
        self.assertLess(ids.index("homesrv3"), ids.index("plex"))              # DFS: szulo a gyermek elott

    def test_root_stays_on_top_even_below_another_node(self):
        tr = inctree.build(self.t, [PLEX], [{"title": "NAS log forwarding", "severity": "low", "hosts": ["homenas2"]}], "homesrv3")
        by = {n["id"]: n for n in tr["nodes"]}
        self.assertEqual((by["homesrv3"]["parent"], by["homesrv3"]["depth"]), (None, 0))
        self.assertEqual(tr["nodes"][0]["id"], "homesrv3")
        self.assertEqual(by["homenas2"]["parent"], None)

    def test_issue_goes_to_the_host_named_in_its_title(self):
        tr = inctree.build(self.t, [], [{"title": "Transcoding failure on plex", "severity": "low", "hosts": ["homenas2", "plex"]}], "")
        self.assertEqual([(n["id"], len(n["issues"])) for n in tr["nodes"]], [("plex", 1)])

    def test_no_root_and_no_topology(self):
        tr = inctree.build(self.t, [PLEX], [], "")
        self.assertIsNone(tr["root"])
        self.assertEqual([(n["id"], n["role"]) for n in tr["nodes"]], [("plex", "alert")])
        self.assertEqual(inctree.build(topology.Topology({"assets": []}), [PLEX], [], "x")["unmatched_alerts"], [PLEX])

    def test_impacted_is_capped(self):
        doc = {"assets": [{"id": "nas", "kind": "host"}] + [{"id": f"svc{i:02d}", "kind": "service", "depends_on": [{"id": "nas", "type": "storage"}]} for i in range(15)]}
        tr = inctree.build(topology.Topology(doc), ["nas down"], [], "nas")
        self.assertEqual(sum(1 for n in tr["nodes"] if n["role"] == "impacted"), inctree.MAX_IMPACTED)
        self.assertEqual(tr["impacted_more"], 15 - inctree.MAX_IMPACTED)

    def test_cycle_in_topology_does_not_loop(self):
        doc = {"assets": [{"id": "a1", "kind": "host", "depends_on": [{"id": "b1", "type": "network"}]},
                          {"id": "b1", "kind": "host", "depends_on": [{"id": "a1", "type": "network"}]}]}
        tr = inctree.build(topology.Topology(doc), ["a1 down", "b1 down"], [], "")
        self.assertEqual(sorted(n["id"] for n in tr["nodes"]), ["a1", "b1"])


I1 = "incident-2026-12-09T07:21:18Z"


class TreeApiTests(IsolatedTestCase):
    R = {"Authorization": "Bearer r-token"}
    A = {"Authorization": "Bearer a-token"}

    def setUp(self):
        self.saved = vlogs.vl_query
        head = {"_time": "2026-12-09T07:21:18Z", "_msg": "[AI incident] nas", "kind": "incident", "id": I1, "alert": NFS + "\n(+1 related)",
                "max_severity": "high", "root_hypothesis": "homenas2", "alert_items": json.dumps([NFS, PLEX])}

        def fake(q, timeout=None, **kw):
            if "kind:incident" in q:
                return [head] if json.dumps(I1) in q else []
            if "kind:issue" in q:
                return [{"parent": I1, "title": "NAS unreachable", "severity": "high", "hosts": "homenas2"}]
            return []
        vlogs.vl_query = fake
        self.rt = runtime.Runtime(Store())
        self.rt.bootstrap()
        self.c = TestClient(console.create_app(self.rt, tokens={"read": "r-token", "admin": "a-token"}))

    def tearDown(self):
        vlogs.vl_query = self.saved

    def test_tree_from_the_current_topology(self):
        r = self.c.put("/api/v1/config/topology", headers=self.A, json={"content": DOC, "comment": "t"})
        self.assertIn(r.status_code, (200, 201), r.text)
        j = self.c.get(f"/api/v1/incidents/{I1}/tree", headers=self.R).json()
        self.assertEqual(j["root"], "homenas2")
        self.assertEqual({n["id"] for n in j["nodes"]}, {"homenas2", "homesrv3", "plex", "sonarr"})
        self.assertEqual(j["time"], "2026-12-09T07:21:18Z")
        self.assertTrue(j["topology_rev"])

    def test_errors(self):
        self.assertEqual(self.c.get("/api/v1/incidents/incident-2026-01-01T00:00:00Z/tree", headers=self.R).status_code, 404)
        self.assertEqual(self.c.get(f"/api/v1/incidents/{I1}/tree").status_code, 401)


if __name__ == "__main__":
    unittest.main()
