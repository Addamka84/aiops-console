"""Gepmetrikak az incidens-elemzeshez (vmetrics.py): gepvalasztas, pillanatkep, eltero ertekek, prompt-sorok, kikapcsolas, hibaturés,
a munka bemenete es a tarolt incidensfej.
Futtatas (a stacks/aiops-console mappabol): python3 -m unittest discover -s tests
"""
import datetime as dt
import json
import os
import sys
import unittest

from _base import IsolatedTestCase

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))
import core  # noqa: E402
import jobs  # noqa: E402
import vmetrics  # noqa: E402
from test_incident import Base, Pool, known  # noqa: E402

T = dt.datetime(2026, 11, 16, 7, 14, tzinfo=dt.timezone.utc)
END = int(T.timestamp())


def series(inst, vals, **extra):
    return {"metric": dict(instance=inst, **extra), "values": [[END - (len(vals) - 1 - i) * 60, str(v)] for i, v in enumerate(vals)]}


class FakeVM:
    """Hamis VictoriaMetrics: a lekerdezes kulcsa (vmetrics.QUERIES) szerint ad adatot."""

    def __init__(self, hosts=("homesrv", "homesrv3", "homenas2"), data=None, base=None, fail=False, cont=None):
        self.hosts, self.data, self.base, self.fail, self.calls = list(hosts), data or {}, base or {}, fail, []
        self.cont = cont or {}     # kontener-lekerdezesek (vmetrics.CQUERIES kulcsa) -> [(instance, name, ertek)] vagy kivetel

    def key_of(self, q):
        for k, tmpl in vmetrics.QUERIES.items():
            head = tmpl.split("{{")[0]
            if q.startswith(head) or q.startswith("avg_over_time((" + head) or q.startswith("max_over_time((" + head):
                return k
        return None

    def __call__(self, path, params):
        self.calls.append((path, params))
        if self.fail:
            raise OSError("connection refused")
        q = params["query"]
        for k, tmpl in vmetrics.CQUERIES.items():
            if 'job="cadvisor"' in q and q.startswith(tmpl.split("{{")[0]):
                c = self.cont.get(k, [])
                if isinstance(c, Exception):
                    raise c
                return [{"metric": {"instance": i, "name": n}, "value": [END, str(v)]} for i, n, v in c]
        if q.startswith("max by(instance)(max_over_time(up"):
            return [{"metric": {"instance": h}, "value": [END, "1"]} for h in self.hosts]
        k = self.key_of(q)
        if path.endswith("query_range"):
            return self.data.get(k, [])
        return [{"metric": m, "value": [END, str(v)]} for m, v in self.base.get(k, [])]


def normal_data(host="homesrv", n=61):
    return {"up": [series(host, [1] * n)], "cpu": [series(host, [10] * n)], "load": [series(host, [0.2] * n)],
            "mem": [series(host, [40] * n)], "disk": [series(host, [50] * n, mountpoint="/")], "io": [series(host, [3] * n)],
            "neterr": [series(host, [0] * n)]}


class VmBase(IsolatedTestCase):
    def setUp(self):
        self.saved = {k: core.CFG.get(k) for k in ("VM_URL", "METRIC_CONTEXT", "METRIC_CONTEXT_MIN")}
        self.saved_get = vmetrics._get
        core.CFG.update(VM_URL="http://vm:8428", METRIC_CONTEXT="on", METRIC_CONTEXT_MIN=60)

    def tearDown(self):
        core.CFG.update(self.saved)
        vmetrics._get = self.saved_get


class PickHosts(unittest.TestCase):
    def test_root_first_and_whole_words_only(self):
        job = {"alert_text": "NFS not responding on homesrv3", "correlation": {"root": "homenas2", "cis": ["homesrv3", "homenas2"]}}
        self.assertEqual(vmetrics.pick_hosts(job, None, ["homesrv", "homesrv3", "homenas2"]), ["homenas2", "homesrv3"])

    def test_labels_and_evidence_hosts(self):
        job = {"alert_text": "JournaldCritical", "alert_labels": [{"host": "homesrv"}]}
        ev = {"kept": ["homenas2 | kernel | 3x | ata1: failed command"]}
        self.assertEqual(vmetrics.pick_hosts(job, ev, ["homesrv", "homesrv3", "homenas2"]), ["homesrv", "homenas2"])

    def test_limit_and_no_match(self):
        job = {"alert_text": "a b c d", "items": [{"text": "a"}, {"text": "b c d"}]}
        self.assertEqual(vmetrics.pick_hosts(job, None, ["a", "b", "c", "d"]), ["a", "b", "c"])
        self.assertEqual(vmetrics.pick_hosts({"alert_text": "router down"}, None, ["homesrv"]), [])

    def test_unsafe_instance_names_are_ignored(self):
        self.assertEqual(vmetrics.pick_hosts({"alert_text": 'x".*'}, None, ['x".*']), [])


class Collect(VmBase):
    def test_normal_host_gives_one_normal_line(self):
        vm = FakeVM(data=normal_data(), base={"cpu": [({"instance": "homesrv"}, 12)]})
        snap = vmetrics.collect(["homesrv"], T, 60, vm)
        m = snap["hosts"]["homesrv"]
        self.assertEqual(m["flags"], [])
        self.assertEqual(m["cpu"]["base"], 12)
        lines = vmetrics.describe(snap)
        self.assertIn("Host metrics", lines[0])
        self.assertTrue(lines[1].startswith("- homesrv: normal (CPU 10%"), lines[1])
        self.assertIn("fullest disk / 50%", lines[1])

    def test_full_disk_and_cpu_pressure_are_flagged(self):
        d = normal_data()
        d["cpu"] = [series("homesrv", [10] * 40 + [95] * 21)]
        d["disk"] = [series("homesrv", [50] * 61, mountpoint="/"),
                     series("homesrv", [96] * 61, mountpoint="/srv/dev-disk-by-uuid-43b2eb48-4b4a-4f23-84b3-16f8872126a1")]
        vm = FakeVM(data=d, base={"disk": [({"instance": "homesrv", "mountpoint": "/srv/dev-disk-by-uuid-43b2eb48-4b4a-4f23-84b3-16f8872126a1"}, 81)]})
        snap = vmetrics.collect(["homesrv"], T, 60, vm)
        fl = snap["hosts"]["homesrv"]["flags"]
        self.assertIn("disk /srv/dev-disk-by-uuid-43b2eb48 96% full (24h avg 81%)", fl)
        self.assertTrue(any(f.startswith("CPU max 95%, >= 85% for 21 min") for f in fl), fl)
        self.assertIn("ABNORMAL", vmetrics.describe(snap)[1])

    def test_growing_disk_is_flagged_below_90(self):
        d = normal_data()
        d["disk"] = [series("homesrv", [70] * 61, mountpoint="/data")]
        snap = vmetrics.collect(["homesrv"], T, 60, FakeVM(data=d, base={"disk": [({"instance": "homesrv", "mountpoint": "/data"}, 60)]}))
        self.assertEqual(snap["hosts"]["homesrv"]["flags"], ["disk /data 70% full (24h avg 60%)"])

    def test_host_without_samples_is_down(self):
        snap = vmetrics.collect(["homesrv3"], T, 60, FakeVM(data={}))
        self.assertEqual(snap["hosts"]["homesrv3"]["flags"], ["host or exporter not answering for 60 min"])

    def test_gap_in_up_counts_as_down(self):
        d = normal_data()
        d["up"] = [series("homesrv", [1] * 30 + [0] * 10)]       # 40 minta a 61-bol: 10 nulla + 21 hianyzo
        snap = vmetrics.collect(["homesrv"], T, 60, FakeVM(data=d, base={"up": [({"instance": "homesrv"}, 1)]}))
        self.assertEqual(snap["hosts"]["homesrv"]["up"]["down_min"], 31)

    def test_new_host_leading_gap_is_not_down(self):
        # 2026-12-14: a frissen felvett gepnek az ablak elott nincs adata; az elso minta elotti resz nem leallas
        d = normal_data()
        d["up"] = [series("homesrv", [1] * 2)]
        snap = vmetrics.collect(["homesrv"], T, 60, FakeVM(data=d))
        self.assertEqual(snap["hosts"]["homesrv"]["up"]["down_min"], 0)
        self.assertTrue(snap["hosts"]["homesrv"]["up"]["new"])
        self.assertEqual(snap["hosts"]["homesrv"]["flags"], [])

    def test_new_host_zero_after_start_still_counts(self):
        d = normal_data()
        d["up"] = [series("homesrv", [1] * 5 + [0] * 3)]
        snap = vmetrics.collect(["homesrv"], T, 60, FakeVM(data=d))
        self.assertEqual(snap["hosts"]["homesrv"]["up"]["down_min"], 3)

    def test_reboot_inside_window_is_flagged_with_the_gap(self):
        boot = END - 20 * 60                      # 20 perce indult; elotte 9 mintanyi (10 perc) res
        old = END - 30 * 24 * 3600
        vals = [old] * 31 + [None] * 9 + [boot] * 21
        d = normal_data()
        d["boot"] = [{"metric": {"instance": "homesrv"}, "values": [[END - (60 - i) * 60, str(v)] for i, v in enumerate(vals) if v is not None]}]
        snap = vmetrics.collect(["homesrv"], T, 60, FakeVM(data=d))
        b = snap["hosts"]["homesrv"]["boot"]
        self.assertEqual((b["uptime_min"], b["gap_min"]), (20, 10))
        self.assertEqual(b["stopped"], core.iso(dt.datetime.fromtimestamp(END - 30 * 60, dt.timezone.utc)))
        self.assertIn("host rebooted: booted 06:54 UTC (20 min before the alert), metrics stopped 06:44 UTC (10 min before boot)",
                      snap["hosts"]["homesrv"]["flags"])
        self.assertIn("ABNORMAL", vmetrics.describe(snap)[1])

    def test_boot_long_before_the_window_or_jitter_is_not_a_reboot(self):
        old = END - 3 * 24 * 3600
        d = normal_data()
        d["boot"] = [series("homesrv", [old] * 30 + [old + 1] * 31)]
        snap = vmetrics.collect(["homesrv"], T, 60, FakeVM(data=d))
        self.assertNotIn("boot", snap["hosts"]["homesrv"])
        self.assertEqual(snap["hosts"]["homesrv"]["flags"], [])

    def test_booted_in_window_without_earlier_samples(self):
        d = normal_data(n=11)
        d["boot"] = [series("homesrv", [END - 12 * 60] * 11)]
        b = vmetrics.collect(["homesrv"], T, 60, FakeVM(data=d))["hosts"]["homesrv"]["boot"]
        self.assertEqual((b["uptime_min"], "stopped" in b), (12, False))

    def test_swap_and_net_errors(self):
        d = normal_data()
        d["swap"] = [series("homesrv", [70] * 61)]
        d["neterr"] = [series("homesrv", [0] * 60 + [2.5])]
        snap = vmetrics.collect(["homesrv"], T, 60, FakeVM(data=d, base={"swap": [({"instance": "homesrv"}, 20)]}))
        self.assertEqual(snap["hosts"]["homesrv"]["flags"], ["swap used max 70% (24h avg 20%)", "network errors max 2.5/s"])

    def test_query_uses_only_the_chosen_hosts_and_window(self):
        vm = FakeVM(data=normal_data())
        vmetrics.collect(["homesrv", "homenas2"], T, 30, vm)
        rng = [p for path, p in vm.calls if path.endswith("query_range")]
        self.assertEqual(len(rng), len(vmetrics.QUERIES))
        self.assertTrue(all('instance=~"homesrv|homenas2"' in p["query"] for p in rng))
        self.assertTrue(all(p["start"] == END - 1800 and p["end"] == END for p in rng))
        base = [p["query"] for path, p in vm.calls if path.endswith("/query") and 'job="cadvisor"' not in p["query"]]
        self.assertEqual(len(base), len(vmetrics.QUERIES) - 1)          # a boot-idonek nincs elozo napi alapja
        self.assertEqual([q for q in base if q.startswith("max_over_time((up")], ['max_over_time((up{job="node",instance=~"homesrv|homenas2"})[24h] offset 30m)'])
        self.assertTrue(all(q.startswith("avg_over_time((") and q.endswith("[24h:5m] offset 30m)") for q in base if not q.startswith("max_over_time((up")))


    def test_container_oom_is_flagged_even_on_a_normal_host(self):
        vm = FakeVM(data=normal_data(), cont={"oom": [("homesrv", "frigate", 2)], "mem": [("homesrv", "frigate", 3.3e9)]})
        snap = vmetrics.collect(["homesrv"], T, 60, vm)
        self.assertEqual(snap["hosts"]["homesrv"]["flags"], ["container OOM-killed in the window: frigate (2x)"])
        self.assertNotIn("mem", snap["hosts"]["homesrv"]["containers"])     # normal memoria: nincs top-lista (es lekerdezes sem)
        self.assertFalse(any("container_memory" in p["query"] for _, p in vm.calls))
        self.assertIn("ABNORMAL", vmetrics.describe(snap)[1])

    def test_top_containers_only_on_memory_or_cpu_pressure(self):
        d = normal_data()
        d["mem"] = [series("homesrv", [40] * 50 + [96] * 11)]
        d["cpu"] = [series("homesrv", [10] * 40 + [95] * 21)]
        vm = FakeVM(data=d, cont={"mem": [("homesrv", "immich", 8.7e8), ("homesrv", "frigate", 3.3e9)], "mem_base": [("homesrv", "frigate", 1.2e9)],
                                  "cpu": [("homesrv", "frigate", 1.5)]})
        fl = vmetrics.collect(["homesrv"], T, 60, vm)["hosts"]["homesrv"]["flags"]
        self.assertIn("top memory containers (window max): frigate 3.3 GB (24h avg 1.2 GB), immich 870 MB", fl)
        self.assertIn("top CPU containers (window max): frigate 1.50 cores", fl)
        q = [p["query"] for _, p in vm.calls if 'job="cadvisor"' in p["query"]]
        self.assertTrue(all('instance=~"homesrv",name!=""' in x for x in q), q)
        self.assertTrue(any(x.startswith("topk by(instance)(3, max by(instance,name)(max_over_time(container_memory_working_set_bytes") for x in q))

    def test_container_query_failure_keeps_the_host_lines(self):
        d = normal_data()
        d["mem"] = [series("homesrv", [96] * 61)]
        snap = vmetrics.collect(["homesrv"], T, 60, FakeVM(data=d, cont={"oom": OSError("down")}))
        self.assertEqual(snap["hosts"]["homesrv"]["flags"], ["memory used max 96%"])

    def test_cpu_and_load_fall_back_to_recorded_series(self):
        # HA Pi (Glances): nincs node_cpu_seconds_total, a logstack 'normalize' szabalyai rogzitik a szazalekot es a magszamot
        sel = vmetrics._sel(["homeassistant"])
        cpu, load = vmetrics.QUERIES["cpu"].format(sel=sel), vmetrics.QUERIES["load"].format(sel=sel)
        self.assertIn(' or max by(instance)(instance:cpu_busy:percent{job="node",instance=~"homeassistant"})', cpu)
        self.assertTrue(load.endswith(' or max by(instance)(instance:cpu_cores:count{job="node",instance=~"homeassistant"}))'))
        self.assertTrue(load.startswith('max by(instance)(node_load5{job="node",instance=~"homeassistant"}) / (count by(instance)'))


class Context(VmBase):
    JOB = {"kind": "incident", "alert_text": "disk alert on homesrv"}

    def test_off_without_url_or_switch(self):
        vm = FakeVM(data=normal_data())
        core.CFG["VM_URL"] = ""
        self.assertIsNone(vmetrics.context(self.JOB, None, T, vm))
        core.CFG.update(VM_URL="http://vm:8428", METRIC_CONTEXT="off")
        self.assertIsNone(vmetrics.context(self.JOB, None, T, vm))
        core.CFG["METRIC_CONTEXT"] = "on"
        self.assertIsNone(vmetrics.context(dict(self.JOB, metric_context=False), None, T, vm))
        self.assertEqual(vm.calls, [])

    def test_no_host_and_error_return_none(self):
        self.assertIsNone(vmetrics.context({"alert_text": "router down"}, None, T, FakeVM()))
        self.assertIsNone(vmetrics.context(self.JOB, None, T, FakeVM(fail=True)))

    def test_snapshot_has_lines_and_hosts(self):
        snap = vmetrics.context(self.JOB, None, T, FakeVM(data=normal_data()))
        self.assertEqual(list(snap["hosts"]), ["homesrv"])
        self.assertEqual(snap["minutes"], 60)
        self.assertEqual(len(snap["lines"]), 2)
        json.dumps(snap)


class JobInput(Base):
    def setUp(self):
        super().setUp()
        self.saved_cfg = {k: core.CFG.get(k) for k in ("VM_URL", "METRIC_CONTEXT")}
        self.saved_get = vmetrics._get
        core.CFG.update(VM_URL="http://vm:8428", METRIC_CONTEXT="on")
        vmetrics._get = FakeVM(data=normal_data("homesrv3"))

    def tearDown(self):
        core.CFG.update(self.saved_cfg)
        vmetrics._get = self.saved_get
        super().tearDown()

    def test_metric_lines_reach_the_model_input(self):
        self.assertEqual(jobs.run_job(self.job(), known(), Pool()), "retry")
        text = "\n".join(self.extra[0])
        self.assertIn("== Host metrics", text)
        self.assertIn("- homesrv3: normal", text)

    def test_comparison_replay_leaves_metrics_out(self):
        jobs.run_job(dict(self.job(), metric_context=False), known(), Pool())
        self.assertNotIn("Host metrics", "\n".join(self.extra[0]))

    def test_vm_failure_does_not_block_the_job(self):
        vmetrics._get = FakeVM(fail=True)
        self.assertEqual(jobs.run_job(self.job(), known(), Pool()), "retry")   # a hamis modell miatt; a VM hibaja nem dob
        self.assertNotIn("Host metrics", "\n".join(self.extra[0]))

    def test_digest_has_no_metrics(self):
        jobs.run_job(self.job(kind="digest"), known(), Pool())
        self.assertEqual(vmetrics._get.calls, [])


class StoredHead(unittest.TestCase):
    def test_snapshot_goes_into_the_incident_head(self):
        hm = {"at": "2026-11-16T07:14:00Z", "minutes": 60, "hosts": {"homesrv": {"flags": []}}, "lines": ["x"]}
        res = {"kind": "incident", "summary": "s", "issues": [], "model": "m", "endpoint": "e", "window": "a..b", "all_clear": True,
               "dropped_known": 0, "secs": 1, "prompt_tokens": 1, "out_tokens": 1, "host_metrics": hm}
        head = jobs.to_events(res)[0]
        self.assertEqual(json.loads(head["host_metrics"]), hm)
        self.assertNotIn("host_metrics", jobs.to_events(dict(res, host_metrics=None))[0])


if __name__ == "__main__":
    unittest.main()
