"""2.1: kozos leallas (outage.py). A 2026-12-19-i aramszunet idosora altalanos nevekkel: pi1, srv1, nas1 ujraindul, srv2 a nas1-tol fugg,
az edge gep fuggetlen. Ellenorzi: egy incidens a leallas utani riasztasokbol, a leallas elottiek kulon, ami tuzelo marad, kulon incidens,
es hogy hiba eseten riasztas nem vesz el."""
import datetime as dt
import json
import os
import sys
from unittest import mock

from _base import IsolatedTestCase

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "src"))
os.environ.setdefault("KNOWN_FILE", os.path.join(HERE, "fixtures", "known.json"))

import aiops  # noqa: E402
import core  # noqa: E402
import jobs  # noqa: E402
import outage  # noqa: E402
import topology  # noqa: E402
import vlogs  # noqa: E402
import vmetrics  # noqa: E402
from store import Store  # noqa: E402

TOPO = {"assets": [
    {"id": "router", "name": "router", "kind": "network"},
    {"id": "nas1", "name": "nas1", "kind": "host", "ip": "10.0.0.3", "depends_on": [{"id": "router", "type": "network"}]},
    {"id": "nas2", "name": "nas2", "kind": "host", "ip": "10.0.0.4", "depends_on": [{"id": "router", "type": "network"}]},
    {"id": "srv1", "name": "srv1", "kind": "host", "depends_on": [{"id": "router", "type": "network"}]},
    {"id": "srv2", "name": "srv2", "kind": "host", "depends_on": [{"id": "nas1", "type": "storage"}, {"id": "nas2", "type": "storage"}]},
    {"id": "edge", "name": "edge", "kind": "host"},
    {"id": "victorialogs", "name": "victorialogs", "kind": "container", "runs_on": "srv1"},
]}


def T(hms):
    h, m, s = (int(x) for x in hms.split(":"))
    return dt.datetime(2026, 12, 19, h, m, s, tzinfo=dt.timezone.utc)


OLD = T("00:00:00").timestamp() - 86400
# gep: (boot, az utolso minta a boot elott, az uj boot elso mintaja)
BOOTS = {"pi1": ("16:07:34", "16:06:40", "16:12:10"), "srv1": ("16:11:18", "16:07:42", "16:12:12"), "nas1": ("16:11:28", "16:07:59", "16:13:59")}
STEADY = ("srv2", "edge")


class Base(IsolatedTestCase):
    def setUp(self):
        self.saved = (vlogs.vl_query, vlogs.vl_insert, vmetrics._get)
        self.boots, self.steady = dict(BOOTS), list(STEADY)
        self.vm_down = False
        self.alert_log: list[dict] = []
        self.vl_down = False
        vlogs.vl_query = self.fake_vl
        vlogs.vl_insert = lambda ev: None
        vmetrics._get = self.fake_vm
        self.store = Store()
        aiops.STORE = self.store
        core.TOPOLOGY = topology.Topology(TOPO)
        core.CFG.update({"OUTAGE_MODE": "on", "OUTAGE_MIN_HOSTS": 2, "OUTAGE_SPREAD_MIN": 5, "OUTAGE_WINDOW_MIN": 15, "VM_URL": "http://vm",
                         "CORRELATE_MODE": "on", "CORRELATE_SETTLE_S": 90, "CORRELATE_WINDOW_MIN": 10, "RECUR_MODE": "fold",
                         "PIPELINE_CONTAINERS": "victorialogs"})
        core.RULES.clear()
        core.RULES.update({"GapNas1Kernel": {"id": "GapNas1Kernel", "kind": "count", "window_min": 60},
                           "NFSServerNotResponding": {"id": "NFSServerNotResponding", "kind": "raw", "query": '_time:5m "not responding"'}})
        self.state = {"pending": [], "failed": [], "recent_alert_keys": {}, "incident_times": [], "alert_items": [], "outages": []}
        self.now = T("16:00:00")

    def tearDown(self):
        vlogs.vl_query, vlogs.vl_insert, vmetrics._get = self.saved

    def fake_vm(self, path, params):
        if self.vm_down:
            raise OSError("refused")
        q, t = params["query"], params["time"]
        row = lambda h, v: {"metric": {"instance": h}, "value": [t, str(v)]}
        if "tlast_over_time" in q:
            h = next(x for x in self.boots if f'instance="{x}"' in q)
            return [row(h, T(self.boots[h][1]).timestamp())]
        out = [row(h, OLD) for h in self.steady]
        for h, (boot, stop, seen) in self.boots.items():
            if seen and t >= T(seen).timestamp():
                out.append(row(h, T(boot).timestamp()))
            elif t <= T(stop).timestamp() + 300:
                out.append(row(h, OLD))
        return out

    def fake_vl(self, q, timeout=None, **kw):
        if "appname:=alert" in q:
            if self.vl_down:
                raise OSError("down")
            return [r for r in self.alert_log if json.dumps(r["alertname"]) in q]
        return []

    def fire(self, hms, name, text, *labels, root="", status="firing", queue=True):
        labs = [dict({"alertname": name, **({"root": root} if root else {})}, **lab) for lab in (labels or ({},))]
        alerts = json.dumps([{"status": status, "labels": lab} for lab in labs])
        self.alert_log.append({"_time": hms, "alertname": name, "alert_root": root, "alert_status": status, "alerts": alerts})
        if queue:
            with mock.patch("time.time", return_value=T(hms).timestamp()):
                aiops.queue_alert(self.state, T(hms), f"{name}|{root}", f"[FIRING] {name} x1 {text}",
                                  aiops.alert_labels(alerts, name), at=T(hms).timestamp(), alerts=alerts)

    def flush(self, hms):
        self.now = T(hms)
        with mock.patch("time.time", return_value=self.now.timestamp()):
            aiops.flush_alerts(self.state, self.now)
        return self.state["pending"]

    def finish(self, inc="incident-2026-12-19T16:15:25Z", result="done"):
        """A sor elso munkaja lefut (modell nelkul)."""
        def fake(job, known, pool):
            if inc:
                job["result_id"] = inc
            return result
        with mock.patch.object(jobs, "run_job", fake):
            aiops.run_next(self.state, None, None)

    def nfs(self, hms, status="firing", queue=True):
        self.fire(hms, "NFSServerNotResponding", "10.0.0.3 not responding (srv2)", {"host": "srv2", "severity": "critical"},
                  root="10.0.0.3", status=status, queue=queue)

    def drops(self, hms):
        self.fire(hms, "VictoriaLogsDroppingRows", "log store dropped 1 row", {"severity": "low", "notify": "direct"})


class Replay(Base):
    def test_2026_12_19(self):
        """Ot incidensbol harom: a leallas elotti ketto kulon, a leallas utani riasztasok egyben."""
        self.fire("16:04:06", "KumaMonitorDown", "speaker DOWN", {"monitor": "speaker"})
        self.assertEqual(len(self.flush("16:05:47")), 1)
        self.fire("16:06:31", "JournaldCritical", "srv2 / pulseaudio", {"host": "srv2", "SYSLOG_IDENTIFIER": "pulseaudio"})
        self.vm_down = True                                     # az ujraindulas utan az aiops elobb el, mint a VictoriaMetrics
        self.assertEqual(len(self.flush("16:11:47")), 2)
        self.vm_down = False
        self.drops("16:13:06")
        self.nfs("16:14:06")
        p = self.flush("16:14:46")
        self.assertEqual(len(p), 3)
        job = p[2]
        self.assertEqual(len(job["items"]), 2)                  # a meg varakozo NFS-riasztas is bekerult az elso csomagba
        self.assertEqual([h["host"] for h in job["outage"]["hosts"]], ["pi1", "srv1", "nas1"])
        self.assertEqual(job["outage"]["missing"], [])
        self.assertEqual(job["outage"]["hosts"][1], {"host": "srv1", "stopped": "2026-12-19T16:07:42Z", "booted": "2026-12-19T16:11:18Z"})
        self.assertTrue(job["alert_text"].startswith("3 hosts restarted together (pi1, srv1, nas1; booted 16:07-16:11 UTC)"))
        self.assertEqual(job["keys"], ["CommonRestart|2026-12-19T16:07:34Z"])
        self.assertLessEqual(job["window_from"], "2026-12-19T16:06:40Z")
        self.state["pending"] = [job]
        self.finish()
        self.fire("16:16:53", "HostRebooted", "srv1 rebooted", {"host": "srv1", "severity": "info"})
        self.fire("16:16:53", "GapNas1Kernel", "Gap: nas1 / kernel: 1 line", {"severity": "medium"})
        self.assertEqual(self.flush("16:18:33"), [])            # nincs negyedik incidens
        self.flush("16:18:53")
        ev = self.store.inc_events("incident-2026-12-19T16:15:25Z")
        self.assertEqual([(e["kind"], e["body"]["mode"], e["body"]["alert_key"]) for e in ev],
                         [("outage", "joined", "HostRebooted|"), ("outage", "joined", "GapNas1Kernel|")])
        for name, root, labs in (("NFSServerNotResponding", "10.0.0.3", {"host": "srv2", "severity": "critical"}),
                                 ("HostRebooted", "", {"host": "srv1", "severity": "info"}), ("GapNas1Kernel", "", {"severity": "medium"}),
                                 ("VictoriaLogsDroppingRows", "", {"severity": "low", "notify": "direct"})):
            self.fire("16:18:21", name, "", labs, root=root, status="resolved", queue=False)
        self.flush("16:26:30")
        self.assertEqual(len(self.state["outages"][0]["items"]), 2)       # a 60 perces ablaku szabalyok meg varnak
        self.flush("17:20:00")
        self.assertEqual((self.state["outages"], self.state["alert_items"], self.state["pending"]), ([], [], []))

    def test_shadow_changes_nothing_but_logs(self):
        core.CFG["OUTAGE_MODE"] = "shadow"
        self.drops("16:13:06")
        self.nfs("16:14:06")
        with mock.patch.object(aiops, "log") as lg:
            self.flush("16:14:46")
            self.assertEqual([j["key"] for j in self.state["pending"]], ["VictoriaLogsDroppingRows|"])      # a regi viselkedes
            self.assertNotIn("outage", self.state["pending"][0])
            self.flush("16:15:45")
            self.assertEqual(len(self.state["pending"]), 2)
            self.fire("16:16:53", "HostRebooted", "srv1 rebooted", {"host": "srv1"})
            self.flush("16:18:33")
            self.flush("16:27:00")
        acts = [(c.kwargs["action"], c.kwargs.get("alert_keys") or c.kwargs.get("alert_key")) for c in lg.call_args_list if c.kwargs.get("event") == "outage.shadow"]
        self.assertEqual(acts, [("open", "VictoriaLogsDroppingRows|, NFSServerNotResponding|10.0.0.3"), ("join", "HostRebooted|"),
                                ("release", "NFSServerNotResponding|10.0.0.3"), ("release", "HostRebooted|")])
        self.assertEqual((len(self.state["pending"]), self.state["alert_items"]), (3, []))


class FollowUp(Base):
    def open(self):
        self.drops("16:13:06")
        self.flush("16:14:46")
        self.finish()

    def test_alert_that_keeps_firing_gets_its_own_incident(self):
        self.open()
        self.nfs("16:15:00")
        self.assertEqual(self.flush("16:16:40"), [])
        self.flush("16:26:30")                                  # 15 perccel az utolso boot utan: vissza a szokasos utra
        self.assertEqual([i["key"] for i in self.state["alert_items"]], ["NFSServerNotResponding|10.0.0.3"])
        p = self.flush("16:28:10")
        self.assertEqual(len(p), 1)
        self.assertNotIn("outage", p[0])
        self.assertIn("still firing 15 min after a common restart of nas1, pi1, srv1, see incident-2026-12-19T16:15:25Z", p[0]["alert_text"])
        self.assertEqual([e["body"]["mode"] for e in self.store.inc_events("incident-2026-12-19T16:15:25Z")], ["joined", "released"])

    def test_lead_alert_that_keeps_firing_is_released_too(self):
        self.nfs("16:14:06")
        self.assertIn("outage", self.flush("16:15:46")[0])
        self.finish()
        self.flush("16:26:30")
        self.assertEqual(len(self.flush("16:28:10")), 1)

    def test_partially_resolved_group_still_fires(self):
        self.open()
        a, b = {"host": "srv2", "SYSLOG_IDENTIFIER": "x"}, {"host": "srv1", "SYSLOG_IDENTIFIER": "y"}
        self.fire("16:15:00", "JournaldCritical", "", a, b)
        self.flush("16:16:40")
        self.fire("16:20:00", "JournaldCritical", "", a, status="resolved", queue=False)
        self.flush("16:26:30")
        self.assertEqual(len(self.state["alert_items"]), 1)

    def test_skipped_or_lost_incident_releases_the_joined_alerts(self):
        self.drops("16:13:06")
        self.flush("16:14:46")
        self.nfs("16:15:00")
        self.flush("16:16:40")
        self.assertEqual(self.state["alert_items"], [])         # csatlakozott, az incidens meg a sorban
        self.finish(inc="")                                     # a sorai zajnak szamitanak: nem lett incidens
        self.flush("16:17:00")
        self.assertEqual([i["key"] for i in self.state["alert_items"]], ["NFSServerNotResponding|10.0.0.3"])
        self.assertNotIn("outage", self.flush("16:18:40")[0])

    def test_log_store_failure_retries_then_releases(self):
        self.open()
        self.nfs("16:15:00")
        self.flush("16:16:40")
        self.vl_down = True
        self.flush("16:27:00")
        self.assertEqual(self.state["alert_items"], [])
        self.flush("16:57:00")
        self.assertEqual(len(self.state["alert_items"]), 1)

    def test_state_survives_a_restart_and_mode_off(self):
        self.open()
        self.nfs("16:15:00")
        self.flush("16:16:40")
        self.state = json.loads(json.dumps(self.state))
        core.CFG["OUTAGE_MODE"] = "off"
        self.flush("16:26:30")
        self.assertEqual(len(self.state["alert_items"]), 1)

    def test_late_alert_does_not_open_a_second_common_incident(self):
        self.open()
        self.state["outages"][0]["items"] = []
        self.nfs("16:26:00")
        self.flush("16:27:20")
        self.flush("16:27:40")
        self.assertFalse([j for j in self.state["pending"] if "outage" in j])


class Detection(Base):
    def separate(self, hms):
        p = self.flush(hms)
        self.assertTrue(p)
        self.assertFalse([j for j in p if "outage" in j])
        return p

    def test_single_reboot(self):
        self.boots = {"nas1": BOOTS["nas1"]}
        self.steady += ["srv1", "pi1"]
        self.nfs("16:14:06")
        self.separate("16:15:46")

    def test_reboots_25_minutes_apart(self):
        self.boots = {"nas1": ("15:46:33", "15:44:00", "15:47:00"), "srv1": BOOTS["srv1"]}
        self.nfs("16:14:06")
        self.separate("16:15:46")

    def test_old_restart(self):
        self.nfs("16:30:00")
        self.separate("16:31:40")

    def test_metric_store_error_uses_the_normal_way(self):
        self.vm_down = True
        self.nfs("16:14:06")
        self.separate("16:15:46")

    def test_disabled_without_topology_or_metrics(self):
        core.CFG["VM_URL"] = ""
        self.nfs("16:14:06")
        self.separate("16:15:46")

    def test_host_that_did_not_come_back(self):
        self.boots["srv3"] = ("16:11:00", "16:07:50", "")
        self.nfs("16:14:06")
        f = self.flush("16:15:46")[0]["outage"]
        self.assertEqual(f["missing"], ["srv3"])
        self.assertIn("not back yet: srv3", outage.headline(f))
        self.assertEqual(outage.cap_severity([{"title": "x", "severity": "critical"}], f)[0][0]["severity"], "high")

    def test_group_ignores_a_later_unrelated_reboot(self):
        now = T("16:20:00").timestamp()
        self.assertEqual(sorted(outage.group({"a": now - 600, "b": now - 590, "c": now - 60, "d": OLD}, now)), ["a", "b"])


class Membership(Base):
    def separate(self):
        p = self.flush("16:15:46")
        self.assertEqual(len(p), 1)
        self.assertNotIn("outage", p[0])

    def test_disk_failure_is_never_grouped(self):
        self.fire("16:14:06", "DiskSmartFailed", "nas1 sda", {"host": "nas1"})
        self.separate()

    def test_direct_alert_is_never_grouped(self):
        self.fire("16:14:06", "JournaldSilent", "nas1", {"host": "nas1", "notify": "direct"})
        self.separate()

    def test_alert_from_before_the_restart_stays_separate(self):
        """A VictoriaMetrics mar valaszol, a riasztas eszkoze erintett, de a riasztas a leallas elotti."""
        self.fire("16:06:31", "JournaldCritical", "srv2 / pulseaudio", {"host": "srv2"})
        self.separate()

    def test_unrelated_host(self):
        self.fire("16:14:06", "JournaldCritical", "edge / nginx", {"host": "edge"})
        self.separate()

    def test_group_with_an_unrelated_host(self):
        self.fire("16:14:06", "JournaldCritical", "", {"host": "srv2"}, {"host": "edge"})
        self.separate()

    def test_group_beyond_the_label_limit_is_checked(self):
        self.fire("16:14:06", "JournaldCritical", "", *[{"host": "srv2", "SYSLOG_IDENTIFIER": f"s{n}"} for n in range(4)], {"host": "edge"})
        self.separate()

    def test_host_outside_the_topology_matches_by_name(self):
        self.fire("16:14:06", "HostRebooted", "pi1 rebooted", {"host": "pi1"})
        self.assertIn("outage", self.flush("16:15:46")[0])

    def test_log_shipping_symptom_needs_the_collector_host(self):
        up = {"host": "edge", "SYSLOG_IDENTIFIER": "systemd-journal-upload"}
        self.fire("16:14:06", "JournaldCritical", "", up)
        self.assertIn("outage", self.flush("16:15:46")[0])
        o = dict(self.state["outages"][0], hosts={"nas1": {"boot": 1}, "pi1": {"boot": 1}})
        it = {"key": "JournaldCritical|", "text": "", "ts": T("16:14:06").timestamp(), "alert_labels": [dict(up, alertname="JournaldCritical")]}
        self.assertFalse(outage.belongs(o, it, core.TOPOLOGY))


class Analysis(Base):
    def test_severity_cap_facts_and_replay(self):
        """A modell bemenete tartalmazza a tenyeket, a sulyossag korlatozott, a fej visszajatszhato."""
        self.nfs("16:14:06")
        job = self.flush("16:15:46")[0]
        seen = {}

        def chat(url, system, user, model=None):
            seen.update(system=system, user=user)
            issue = {"title": "NFS server nas1 not responding", "severity": "critical", "status": "ongoing", "hosts": ["nas1", "srv2"],
                     "evidence": "10.0.0.3 not responding", "likely_cause": "", "suggested_action": ""}
            return {"message": {"content": json.dumps({"summary": "NFS outage.", "all_clear": False, "issues": [issue]})}}
        pool = mock.Mock()
        pool.pick.return_value = {"url": "http://m"}
        from knownrules import Known
        inserted = []
        vlogs.vl_insert = inserted.extend
        with mock.patch.object(jobs.llm, "ollama_chat", chat), mock.patch.object(jobs, "should_notify", return_value=False):
            self.assertEqual(jobs.run_job(job, Known(), pool), "done")
        self.assertIn("== Common restart", seen["user"])
        self.assertIn("- srv1: last seen 16:07 UTC, booted 16:11 UTC", seen["user"])
        self.assertIn("do not claim a power outage", seen["system"])
        head = inserted[0]
        self.assertEqual(job["result_id"], head["id"])
        self.assertIn(head["max_severity"], ("info", "low", "medium"))
        self.assertIn("3 hosts restarted together", head["_msg"])
        self.assertEqual(len(json.loads(head["outage"])["hosts"]), 3)
        again, _ = jobs.job_from_head(head)
        self.assertEqual(again["outage"], job["outage"])
