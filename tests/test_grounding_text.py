"""2.1.0-alpha.14: megfigyelo (shadow) megalapozas-or a modell szovegere: a bemenetben nem szereplo topologia-eszkozok listaja."""
import json
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "src"))
os.environ.setdefault("KNOWN_FILE", os.path.join(HERE, "fixtures", "known.json"))

import guards  # noqa: E402
import jobs  # noqa: E402
import metrics  # noqa: E402
from topology import Topology  # noqa: E402

TOPO = Topology({"assets": [
    {"id": "opnsense", "name": "OPNsense", "kind": "network", "aliases": ["OpnSense-Router"]},
    {"id": "homesrv", "name": "homesrv", "kind": "host", "depends_on": [{"id": "opnsense", "type": "network"}]},
    {"id": "homenas2", "name": "homenas2", "kind": "host"},
    {"id": "plex", "name": "Plex", "kind": "service", "runs_on": "homesrv3"},
    {"id": "homesrv3", "name": "homesrv3", "kind": "host"},
]})
USER = ("== ALERT that triggered this analysis:\nNFS server homenas2 not responding\n"
        "== Topology (...):\nhomesrv (host) | depends on: OPNsense (network)\n"
        "== Log lines behind the alert (host | source | count | message):\nhomesrv | kernel | 4x | nfs: server homenas2 not responding")


class TextUngrounded(unittest.TestCase):
    def test_names_from_the_input_and_its_topology_lines_are_grounded(self):
        issues = [{"title": "NFS stall on homesrv", "likely_cause": "homenas2 stopped answering; OpnSense-Router is a possible path issue",
                   "suggested_action": "check homenas2", "hosts": ["homesrv", "homenas2"]}]
        self.assertEqual(guards.text_ungrounded(issues, "homesrv lost its NFS mount from homenas2", USER, TOPO), [])

    def test_a_device_the_input_never_mentioned_is_listed(self):
        issues = [{"title": "NFS stall", "likely_cause": "Plex on homesrv3 saturated the disk", "suggested_action": "", "hosts": ["homesrv"]}]
        self.assertEqual(guards.text_ungrounded(issues, "homesrv lost NFS", USER, TOPO), ["Plex", "homesrv3"])

    def test_summary_and_hosts_field_are_checked_too(self):
        self.assertEqual(guards.text_ungrounded([{"hosts": ["homesrv3"]}], "", USER, TOPO), ["homesrv3"])
        self.assertEqual(guards.text_ungrounded([], "Plex restarted", USER, TOPO), ["Plex"])

    def test_no_topology_means_no_check(self):
        self.assertEqual(guards.text_ungrounded([{"hosts": ["x"]}], "Plex", USER, Topology(None)), [])

    def test_whole_word_match_only(self):
        self.assertEqual(guards.text_ungrounded([], "replex and homesrv3x are not device names", USER, TOPO), [])


class Recorded(unittest.TestCase):
    def test_the_head_carries_the_names_and_nothing_else_changes(self):
        res = {"kind": "incident", "summary": "s", "model": "m", "endpoint": "e", "window": "w", "all_clear": False, "issues": [],
               "dropped_known": 0, "secs": 1, "prompt_tokens": 1, "out_tokens": 1, "alert": "a", "ungrounded_text": ["Plex", "homesrv3"]}
        head = jobs.to_events(res)[0]
        self.assertEqual(head["ungrounded_text"], "Plex, homesrv3")
        self.assertEqual(head["_msg"].count("guard"), 0)              # megfigyelo: az osszefoglalot nem jeloli
        self.assertNotIn("ungrounded_text", jobs.to_events(dict(res, ungrounded_text=[]))[0])

    def test_metric_label_exists(self):
        self.assertIn("grounding_text", metrics.GUARDS)
        self.assertTrue(json.dumps(metrics.GUARDS))


if __name__ == "__main__":
    unittest.main()
