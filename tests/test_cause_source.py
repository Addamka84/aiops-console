"""2.1: az ok-idezet forrasa es gepe (guard_cause a bizonyiteksorokkal, guard_cause_hosts): a topologia-szakasz, a hipotezis es a szakaszcim nem
bizonyitek, es egy nem erintett gep sora sem. A lanc-tesztek a valodi bemenetet epitik fel (evalkit, jobs._run_job replay)."""
import contextlib
import copy
import io
import os
import sys
import unittest
from _base import IsolatedTestCase

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "src"))
sys.path.insert(0, os.path.join(HERE, ".."))
os.environ.setdefault("KNOWN_FILE", os.path.join(HERE, "fixtures", "known.json"))

import guards  # noqa: E402
import jobs  # noqa: E402
import knownrules  # noqa: E402
import metrics  # noqa: E402
import prefilter  # noqa: E402
import topology  # noqa: E402
from evalkit import incidents as inc  # noqa: E402
from prefilter import SourceLine  # noqa: E402

TOPO = topology.Topology({"assets": [
    {"id": "nas-01", "kind": "host", "ip": "192.0.2.10"},
    {"id": "sw-01", "kind": "network"},
    {"id": "vm-app-04", "kind": "host", "aliases": ["App Four"], "depends_on": [{"id": "nas-01", "type": "storage"}, {"id": "sw-01", "type": "network"}]},
    {"id": "gallerix", "kind": "container", "runs_on": "vm-app-04"},
    {"id": "edge-01", "kind": "host", "depends_on": [{"id": "sw-01", "type": "network"}]},
    {"id": "monitor-01", "kind": "host"},
    {"id": "uptime-kuma", "kind": "container", "runs_on": "monitor-01"},
    {"id": "speaker-hall", "name": "Speaker-Hall", "kind": "device", "ip": "192.0.2.58"},
]})
POOL = SourceLine("vm-app-04 | gallerix | 42 error-like lines | 42x connection pool exhausted", ("vm-app-04",))
EDGE = SourceLine("edge-01 | sshd | 1x | cannot open /etc/ssh/key: Permission denied", ("edge-01",))
NAS = SourceLine("nas-01 | kernel | 3x | I/O error, dev sdb, sector <N>", ("nas-01",))
KUMA = SourceLine("monitor-01 | uptime-kuma | 6 error-like lines | 6x Monitor #<N> 'Speaker-Hall': Failing: connect timeout", ("monitor-01",), True)
KUMA_RAW = {"d": [{"host": "monitor-01", "appname": "uptime-kuma", "_msg": "Monitor #<N> 'Speaker-Hall': Failing: connect timeout"}]}


def issue(hosts, quote, cause="c"):
    return {"id": "", "title": "t", "severity": "medium", "status": "ongoing", "known_issue": False, "hosts": list(hosts),
            "evidence": "", "likely_cause": cause, "cause_quote": quote, "suggested_action": ""}


def basis(hosts, quote, lines, topo=TOPO, raw=None, claimed=None):
    """A ket vedelem egymas utan, mint a lancban. -> (cimke, idezet, megjegyzesek szama)"""
    out, n1 = guards.guard_cause([issue(hosts, quote)], "", lines)
    out, n2 = guards.guard_cause_hosts(out, lines, raw or {}, topo, [claimed if claimed is not None else list(hosts)])
    return out[0]["cause_basis"], out[0]["cause_quote"], len(n1) + len(n2)


class Source(IsolatedTestCase):
    def test_quote_is_searched_in_the_evidence_lines_only(self):
        user = "== Topology:\nnas-01 (host) - NFS storage\n" + POOL.text
        out, notes = guards.guard_cause([issue(["vm-app-04"], "nas-01 (host) - NFS storage")], user, [POOL])
        self.assertEqual((out[0]["cause_basis"], out[0]["cause_quote"], len(notes)), ("inferred", "", 1))

    def test_numbers_still_match_the_placeholder(self):
        self.assertEqual(basis(["nas-01"], "I/O error, dev sdb, sector 1234", [NAS])[0], "log")

    def test_without_lines_the_whole_input_counts(self):
        out, _ = guards.guard_cause([issue([], "connection pool exhausted")], POOL.text)
        self.assertEqual(out[0]["cause_basis"], "log")


class Host(IsolatedTestCase):
    def test_own_host_stays_log(self):
        self.assertEqual(basis(["vm-app-04"], "connection pool exhausted", [POOL]), ("log", "connection pool exhausted", 0))

    def test_unrelated_host_is_inferred_with_a_note(self):
        self.assertEqual(basis(["vm-app-04"], "/etc/ssh/key: Permission denied", [POOL, EDGE]), ("inferred", "", 1))   # a kozos switch nem kapcsolat

    def test_unrelated_symptom_is_inferred_too(self):
        line = SourceLine("edge-01 | systemd | 1x | x.service: Failed with result 'exit-code'.", ("edge-01",))
        self.assertEqual(basis(["vm-app-04"], "x.service: Failed with result 'exit-code'", [line])[0], "inferred")

    def test_dependency_stays_log_in_both_directions(self):
        self.assertEqual(basis(["vm-app-04"], "I/O error, dev sdb", [NAS])[0], "log")
        self.assertEqual(basis(["gallerix"], "connection pool exhausted", [POOL])[0], "log")
        self.assertEqual(basis(["nas-01"], "connection pool exhausted", [POOL])[0], "log")

    def test_one_matching_line_is_enough(self):
        other = SourceLine("edge-01 | app | 1x | connection pool exhausted", ("edge-01",))
        self.assertEqual(basis(["vm-app-04"], "connection pool exhausted", [other, POOL])[0], "log")

    def test_undecidable_cases_keep_the_label(self):
        q = "/etc/ssh/key: Permission denied"
        self.assertEqual(basis([], q, [EDGE])[0], "log")                                           # ures hosts
        self.assertEqual(basis(["vm-app-04"], q, [EDGE], topo=None)[0], "log")                     # nincs topologia
        self.assertEqual(basis(["vm-app-04"], q, [EDGE._replace(hosts=())])[0], "log")             # a sor gepe nem ismert
        self.assertEqual(basis(["vm-app-04"], q, [EDGE._replace(hosts=("new-box",))])[0], "log")   # a sor gepe nincs a topologiaban
        self.assertEqual(basis(["new-box"], q, [EDGE])[0], "log")                                  # az ugy gepe nincs a topologiaban

    def test_alias_removed_by_grounding_is_resolved(self):
        self.assertEqual(basis(["edge-01"], "connection pool exhausted", [POOL])[0], "inferred")
        self.assertEqual(basis(["edge-01"], "connection pool exhausted", [POOL], claimed=["edge-01", "App Four"])[0], "log")

    def test_unknown_and_inferred_untouched(self):
        out, notes = guards.guard_cause_hosts([dict(issue(["vm-app-04"], ""), cause_basis="unknown")], [EDGE], {}, TOPO, [["vm-app-04"]])
        self.assertEqual((out[0]["cause_basis"], notes), ("unknown", []))


class Kuma(IsolatedTestCase):
    Q = "'Speaker-Hall': Failing: connect timeout"

    def test_monitored_device_and_kuma_host_are_both_accepted(self):
        self.assertEqual(basis(["speaker-hall"], self.Q, [KUMA], raw=KUMA_RAW)[0], "log")
        self.assertEqual(basis(["monitor-01"], self.Q, [KUMA], raw=KUMA_RAW)[0], "log")

    def test_other_host_is_inferred(self):
        self.assertEqual(basis(["nas-01"], self.Q, [KUMA], raw=KUMA_RAW)[0], "inferred")

    def test_unknown_monitor_keeps_the_label(self):
        line = KUMA._replace(text=KUMA.text.replace("Speaker-Hall", "Garden Lamp"))
        self.assertEqual(basis(["nas-01"], "'Garden Lamp': Failing: connect timeout", [line], raw={})[0], "log")


def journal(host, ident, msg):
    return {"_HOSTNAME": host, "SYSLOG_IDENTIFIER": ident, "PRIORITY": "3", "_msg": msg, "hits": "1",
            "first": "2026-11-20T10:00:05Z", "last": "2026-11-20T10:00:05Z"}


class ChainBase(IsolatedTestCase):
    def setUp(self):
        super().setUp()
        cases, self.defaults = inc.load_cases(inc_dir())
        self.cases = {c["id"]: c for c in cases}


class Chain(ChainBase):
    """A feladat tablazatanak negy esete es a tobbi szakasz a teljes lancon."""
    def run_basis(self, cause, quote, base="cause-unknown-pool", hosts=None, change=None):
        case = copy.deepcopy(self.cases[base])
        if change:
            change(case)
        i = case["canned"]["issues"][0]
        i.update(likely_cause=cause, cause_quote=quote)
        if hosts:
            i["hosts"] = hosts
        cap = {}
        with inc._patched(case, self.defaults, inc.CANNED, cap):
            res = jobs.run_job(dict(case["job"]), knownrules.Known(data=dict(self.defaults["known"])), inc._CannedPool(), replay=True)
        self.user = cap["user"]
        return res["issues"][0]["cause_basis"]

    def test_1_real_line_invented_cause_stays_log(self):
        self.assertEqual(self.run_basis("The evening deploy lowered the pool limit", "connection pool exhausted"), "log")

    def test_2_line_of_an_unrelated_host_is_inferred(self):
        def add(case):
            case["raw"]["b"] = [journal("edge-01", "sshd", "cannot open /etc/ssh/key: Permission denied")]
        self.assertEqual(self.run_basis("Permission problem", "cannot open /etc/ssh/key: Permission denied", change=add), "inferred")
        self.assertIn("edge-01 | sshd", self.user)

    def test_3_topology_text_is_inferred(self):
        self.assertEqual(self.run_basis("NFS storage failure", "nas-01 (host, 192.0.2.10) - NFS storage"), "inferred")
        self.assertIn("nas-01 (host, 192.0.2.10) - NFS storage", self.user)

    def test_4_missing_line_is_inferred(self):
        self.assertEqual(self.run_basis("The disk is full", "No space left on device"), "inferred")

    def test_section_title_known_note_and_hypothesis_are_inferred(self):
        self.assertEqual(self.run_basis("c", "Docker containers, error-like log lines"), "inferred")
        self.assertIn("Docker containers, error-like log lines", self.user)

        def known(case):
            case["raw"]["b"] = [journal("nas-01", "smartd", "Device: /dev/sdb, 8 Currently unreadable (pending) sectors")]
        self.assertEqual(self.run_basis("c", "pending sectors; the replacement is ordered", change=known), "inferred")
        self.assertIn("the replacement is ordered", self.user)
        self.assertEqual(self.run_basis("c", "Root-cause HYPOTHESIS computed from the topology", base="correlated-root"), "inferred")
        self.assertIn("Root-cause HYPOTHESIS", self.user)
        self.assertEqual(self.run_basis("c", "Potentially impacted items (downstream of the hypothesis)", base="correlated-root"), "inferred")

    def test_nas_line_for_a_dependent_vm_stays_log(self):
        def add(case):
            case["raw"]["b"] = [journal("nas-01", "kernel", "I/O error, dev sdb, sector <N>")]
        self.assertEqual(self.run_basis("The NAS disk fails", "I/O error, dev sdb, sector 99", change=add), "log")

    def test_line_cut_by_the_section_limit_is_not_evidence(self):
        def add(case):
            case["raw"]["b"] = [journal("vm-app-04", "app", f"filler message {chr(97 + n) * 4}") for n in range(16)] \
                + [journal("vm-app-04", "app", "the seventeenth pattern text")]
        self.assertEqual(self.run_basis("c", "the seventeenth pattern text", change=add), "inferred")
        self.assertNotIn("seventeenth", self.user)

    def test_kuma_event_and_kuma_log_line(self):
        self.assertEqual(self.run_basis("c", "PING 192.0.2.58 timeout", base="kuma-monitor-host"), "log")
        self.assertEqual(self.run_basis("c", "Monitor #12 'Speaker-Hall': Failing: timeout", base="kuma-monitor-host"), "log")

        def other(case):                                     # a Kuma-sor egy masik gep ugyeben: a monitor nem azt figyeli
            case["canned"]["issues"][0].update(title="Storage slow", evidence="nfs: server not responding")
            case["raw"]["b"] = [journal("nas-01", "nfsd", "nfs: server not responding")]
        self.assertEqual(self.run_basis("c", "Failing: timeout", base="kuma-monitor-host", hosts=["nas-01"], change=other), "inferred")
        self.assertEqual(self.run_basis("c", "PING 192.0.2.58 timeout", base="kuma-monitor-host", hosts=["nas-01"], change=other), "inferred")

    def test_evidence_alert_and_common_restart_lines(self):
        self.assertEqual(self.run_basis("c", "failed to rename /var/log/app.log: Permission denied", base="cause-quote-found"), "log")
        self.assertEqual(self.run_basis("c", "nas-01: last seen 10:16 UTC, booted 10:21 UTC", base="common-restart"), "log")
        self.assertEqual(self.run_basis("c", "[FIRING] HostRebooted x1 rebooted: esx-02", base="common-restart"), "symptom")
        self.assertEqual(self.run_basis("c", "The log lines behind the alert could NOT be retrieved", base="cause-unknown-no-evidence"), "inferred")


def inc_dir():
    return os.path.join(HERE, "..", "evalkit", "incidents")


class ExtraLines(IsolatedTestCase):
    def test_tagged_sections(self):
        f = prefilter.tag_lines(["== Host metrics:", "- a: CPU 1%", "- b: normal"], [("a",), ("b",)])
        self.assertEqual(f, [SourceLine("- a: CPU 1%", ("a",)), SourceLine("- b: normal", ("b",))])

    def test_piped_lines(self):
        f = prefilter.piped_lines(["== New log patterns", "a | sshd | err | NEW 3x | text", "(+2 more not shown)"])
        self.assertEqual(f, [SourceLine("a | sshd | err | NEW 3x | text", ("a",))])

    def test_kuma_flag(self):
        self.assertTrue(prefilter.piped_lines(["m | uptime-kuma | 3x | Monitor #<N> 'X': Failing"])[0].kuma)


class Metrics(ChainBase):
    """A beavatkozasok es a cimkek szamlaloja: eles futasban no, visszajatszasban nem."""
    def live(self, quote, replay):
        case = copy.deepcopy(self.cases["cause-unknown-pool"])
        case["canned"]["issues"][0].update(likely_cause="c", cause_quote=quote)
        with inc._patched(case, self.defaults, inc.CANNED, {}), contextlib.redirect_stdout(io.StringIO()):
            jobs.run_job(dict(case["job"]), knownrules.Known(data=dict(self.defaults["known"])), inc._CannedPool(), dry_run=True, replay=replay)

    def counts(self):
        return [metrics.GUARD_INTERVENTIONS.value(guard="cause")] + [metrics.CAUSE_BASIS.value(kind="incident", basis=b) for b in ("log", "inferred")]

    def test_live_run_counts_labels_and_interventions(self):
        a = self.counts()
        self.live("connection pool exhausted", False)
        self.live("No space left on device", False)
        self.assertEqual([y - x for x, y in zip(a, self.counts())], [1, 1, 1])

    def test_replay_is_not_counted(self):
        a = self.counts()
        self.live("No space left on device", True)
        self.assertEqual(self.counts(), a)


if __name__ == "__main__":
    unittest.main()
