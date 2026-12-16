"""2.1: tervezett valtoztatasok (changes.py): ujra letrehozott konteinerek a konteinernaplokbol; "Recent changes" az incidens-elemzesben;
a naplogyujto lanc ujraletrehozasa utan a tovabbitasi tunetek csendben (2026-12-14: hamis "Log Aggregation Failure" incidens)."""
import datetime as dt
import json
import os
import sys
import unittest
from _base import IsolatedTestCase

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "src"))
os.environ.setdefault("KNOWN_FILE", os.path.join(HERE, "fixtures", "known.json"))

import aiops  # noqa: E402
import changes  # noqa: E402
import core  # noqa: E402
import jobs  # noqa: E402
import vlogs  # noqa: E402

T = dt.datetime(2026, 12, 14, 13, 33, 43, tzinfo=dt.timezone.utc)
ROWS = [  # a 2026-12-14-i eset (VictoriaLogs stats-sorok)
    {"host": "homesrv", "container_name": "aiops", "container_created_at": "2026-12-14T13:20:29.1Z"},
    {"host": "homesrv", "container_name": "victorialogs", "container_created_at": "2026-12-14T13:29:22.5Z"},
    {"host": "homesrv", "container_name": "vmalert", "container_created_at": "2026-12-14T13:29:22.9Z"},
    {"host": "homesrv", "container_name": "alertmanager", "container_created_at": "2026-12-14T13:29:22.1Z"},
    {"host": "homesrv", "container_name": "homarr-v2", "container_created_at": "2026-10-29T09:50:55.8Z"},
    {"host": "homesrv3", "container_name": "plex", "container_created_at": "2026-12-14T13:31:00Z"},
    {"host": "homesrv", "container_name": "x", "container_created_at": ""},
]


class Base(IsolatedTestCase):
    def setUp(self):
        self.saved = vlogs.vl_query
        self.calls = []

        def fake(q, timeout=None, **kw):
            self.calls.append((q, kw))
            if "container_name:*" in q:
                return list(ROWS)
            return []
        vlogs.vl_query = fake
        core.CFG.update({"CHANGE_CONTEXT": "on", "CHANGE_WINDOW_MIN": 30, "PIPELINE_QUIET_MIN": 5,
                         "PIPELINE_CONTAINERS": "victorialogs,vector,vmalert,vmalert-metrics,alertmanager,victoriametrics"})

    def tearDown(self):
        vlogs.vl_query = self.saved


class Recent(Base):
    def test_changes_are_split_by_batch_and_host(self):
        ch = changes.recent(T, 30)
        self.assertEqual([(c["host"], c["at"], c["containers"]) for c in ch], [
            ("homesrv", "2026-12-14T13:20:29Z", ["aiops"]),
            ("homesrv", "2026-12-14T13:29:22Z", ["alertmanager", "victorialogs", "vmalert"]),
            ("homesrv3", "2026-12-14T13:31:00Z", ["plex"])])
        self.assertTrue(self.calls[0][0].startswith("_time:[2026-12-14T13:01:43Z, 2026-12-14T13:34:43Z] container_name:*"))

    def test_context_lines_and_switch(self):
        c = changes.context(T)
        self.assertEqual(c["lines"][2], "- homesrv 13:29 UTC (4 min before the alert): alertmanager, victorialogs, vmalert")
        core.CFG["CHANGE_CONTEXT"] = "off"
        self.assertIsNone(changes.context(T))
        core.CFG["CHANGE_CONTEXT"] = "on"
        self.assertIsNone(changes.context(T - dt.timedelta(days=30)))               # nincs valtozas

    def test_vl_error_gives_nothing(self):
        def boom(q, timeout=None, **kw):
            raise OSError("down")
        vlogs.vl_query = boom
        self.assertIsNone(changes.context(T))
        self.assertIsNone(changes.pipeline_restart(T))


HA_ROWS = [  # valodi Supervisor-sorok mintajara (2026-12-11 / 12-16)
    {"_time": "2026-12-14T13:10:07.5Z", "host": "homeassistant", "_msg": "2026-12-14 14:10:07.507+01:00 INFO (MainThread) [supervisor.homeassistant.core] Updating Home Assistant to version 2026.12.2"},
    {"_time": "2026-12-14T13:10:07.9Z", "host": "homeassistant", "_msg": "2026-12-14 14:10:07.514+01:00 INFO (MainThread) [supervisor.docker.interface] Updating image ghcr.io/home-assistant/raspberrypi5-64-homeassistant:2026.12.1 to ghcr.io/home-assistant/raspberrypi5-64-homeassistant:2026.12.2"},
    {"_time": "2026-12-14T13:25:49Z", "host": "homeassistant", "_msg": "2026-12-14 14:25:49.033+01:00 INFO (MainThread) [supervisor.docker.app] Updating image ghcr.io/esphome/esphome-hassio:2026.11.3 to ghcr.io/esphome/esphome-hassio:2026.12.0"},
    {"_time": "2026-12-14T13:26:10Z", "host": "homeassistant", "_msg": "2026-12-14 14:26:10.000+01:00 INFO (MainThread) [supervisor.docker.app] Updating image 9d859788/aarch64-addon-strimmer:1.0 to 9d859788/aarch64-addon-strimmer:1.1"},
    {"_time": "2026-12-14T13:32:00Z", "host": "homeassistant", "_msg": "2026-12-14 14:32:00.000+01:00 INFO (MainThread) [supervisor.docker.manager] Restarting homeassistant"},
    {"_time": "2026-12-14T13:32:30Z", "host": "homeassistant", "_msg": "2026-12-14 14:32:30.000+01:00 INFO (MainThread) [supervisor.docker.app] Starting Docker app ghcr.io/hassio-addons/glances with version 0.23.2"},
    {"_time": "2026-12-14T12:00:00Z", "host": "homeassistant", "_msg": "[supervisor.docker.manager] Restarting homeassistant"},   # ablakon kivul
]


class HomeAssistant(Base):
    def setUp(self):
        super().setUp()

        def fake(q, timeout=None, **kw):
            self.calls.append((q, kw))
            if "hassio_supervisor" in q:
                return list(HA_ROWS)
            return list(ROWS) if "container_name:*" in q else []
        vlogs.vl_query = fake

    def test_supervisor_changes_are_listed_with_the_containers(self):
        ha = [c for c in changes.recent(T, 30) if c["host"] == "homeassistant"]
        self.assertEqual([(c["at"], c["containers"]) for c in ha], [
            ("2026-12-14T13:10:07Z", ["Home Assistant Core update to 2026.12.2"]),
            ("2026-12-14T13:25:49Z", ["app update esphome-hassio 2026.11.3 -> 2026.12.0", "app update strimmer 1.0 -> 1.1"]),
            ("2026-12-14T13:32:00Z", ["Home Assistant Core restart"])])
        q = [c[0] for c in self.calls if "hassio_supervisor" in c[0]][0]
        self.assertTrue(q.startswith("_time:[2026-12-14T13:01:43Z, 2026-12-14T13:34:43Z] appname:=hassio_supervisor ("))

    def test_line_wording(self):
        lines = changes.context(T)["lines"]
        self.assertIn("- homeassistant 13:32 UTC (1 min before the alert): Home Assistant Core restart", lines)
        self.assertTrue(lines[0].startswith("== Recent changes (before the alert: recreated containers"))

    def test_supervisor_error_keeps_the_containers(self):
        def fake(q, timeout=None, **kw):
            if "hassio_supervisor" in q:
                raise OSError("down")
            return list(ROWS) if "container_name:*" in q else []
        vlogs.vl_query = fake
        self.assertEqual([c["host"] for c in changes.recent(T, 30)], ["homesrv", "homesrv", "homesrv3"])

    def test_app_name(self):
        self.assertEqual(changes._app_name("ghcr.io/hassio-addons/glances"), "glances")
        self.assertEqual(changes._app_name("local/aarch64-addon-govee_oneclick"), "govee_oneclick")
        self.assertEqual(changes._app_name("ghcr.io/music-assistant/server"), "music-assistant/server")

    def test_repeated_line_is_listed_once(self):
        HA_ROWS.append(dict(HA_ROWS[2], _time="2026-12-14T13:29:00Z"))
        try:
            labels = [x for c in changes.recent(T, 30) for x in c["containers"]]
        finally:
            HA_ROWS.pop()
        self.assertEqual(labels.count("app update esphome-hassio 2026.11.3 -> 2026.12.0"), 1)

    def test_ha_changes_do_not_count_as_a_pipeline_restart(self):
        self.assertEqual(changes.pipeline_restart(T)["host"], "homesrv")


class Pipeline(Base):
    UPLOAD = [{"alertname": "JournaldCritical", "host": "homesrv", "SYSLOG_IDENTIFIER": "systemd-journal-upload"}]

    def test_symptoms(self):
        self.assertTrue(changes.is_pipeline_symptom("x", self.UPLOAD))
        self.assertTrue(changes.is_pipeline_symptom("x", [{"alertname": "GapHomesrvUptimeKuma"}]))
        self.assertTrue(changes.is_pipeline_symptom("x", [{"alertname": "HomeAssistantSilent"}]))
        self.assertTrue(changes.is_pipeline_symptom("rsyslogd: omfwd: connection refused", []))
        self.assertFalse(changes.is_pipeline_symptom("Uptime Kuma: Panel LE ALLT", [{"alertname": "KumaMonitorDown", "monitor": "Panel"}]))

    def test_restart_window(self):
        self.assertEqual(changes.pipeline_restart(T)["containers"], ["alertmanager", "victorialogs", "vmalert"])
        self.assertIsNone(changes.pipeline_restart(T + dt.timedelta(minutes=10)))
        core.CFG["PIPELINE_QUIET_MIN"] = 0
        self.assertIsNone(changes.pipeline_restart(T))

    def test_poll_suppresses_only_pipeline_symptoms(self):
        state = {"pending": [], "recent_alert_keys": {}, "incident_times": [], "alert_items": [], "last_alert_ts": "2026-12-14T13:29:00.000000Z"}
        alerts = [
            {"_time": "2026-12-14T13:30:22.6Z", "alertname": "JournaldCritical", "alert_root": "", "_msg": "Hiba/kritikus journal-sor: homesrv / systemd-journal-upload",
             "alerts": json.dumps([{"labels": self.UPLOAD[0]}])},
            {"_time": "2026-12-14T13:30:30Z", "alertname": "KumaMonitorDown", "alert_root": "", "_msg": "Uptime Kuma: Panel LE ALLT",
             "alerts": json.dumps([{"labels": {"alertname": "KumaMonitorDown", "monitor": "Panel"}}])},
        ]

        def fake(q, timeout=None, **kw):
            if "appname:=alert" in q:
                return list(alerts)
            return list(ROWS) if "container_name:*" in q else []
        vlogs.vl_query = fake
        core.CFG["CORRELATE_MODE"] = "off"
        aiops.poll_incidents(state, T)
        self.assertEqual([j["key"] for j in state["pending"]], ["KumaMonitorDown|"])
        self.assertEqual(core.STATUS.get("pipeline_restart_suppressed"), 1)


class Stored(unittest.TestCase):
    def test_head_carries_changes(self):
        res = {"kind": "incident", "summary": "s", "model": "m", "endpoint": "e", "window": "w", "all_clear": False, "issues": [],
               "dropped_known": 0, "secs": 1, "prompt_tokens": 1, "out_tokens": 1, "alert": "a",
               "changes": [{"host": "homesrv", "at": "2026-12-14T13:29:22Z", "containers": ["victorialogs"]}]}
        self.assertEqual(json.loads(jobs.to_events(res)[0]["changes"])[0]["containers"], ["victorialogs"])
        self.assertNotIn("changes", jobs.to_events(dict(res, changes=[]))[0])


if __name__ == "__main__":
    unittest.main()
