"""Mikor tortent: az ugyek elso / utolso elofordulasa a naplo mintasoraibol (guards.guard_times), es a megjelenitese a Pushover-uzenetben."""
import datetime as dt
import html
import os
import re
import sys
import unittest
import zoneinfo
from unittest import mock
from _base import IsolatedTestCase

HERE = os.path.dirname(os.path.abspath(__file__))
os.environ.setdefault("STATE_FILE", os.path.join(os.environ.get("TEMP", "/tmp"), "aiops-test-state.json"))
sys.path.insert(0, os.path.join(HERE, "..", "src"))
import core  # noqa: E402
import guards  # noqa: E402
import notify  # noqa: E402

CET = dt.timezone(dt.timedelta(hours=1), "CET")


def at(hhmm, day=24):
    h, m = hhmm.split(":")
    return dt.datetime(2026, 12, day, int(h), int(m))


def row(host, ident, first, last, msg):
    return (host, ident, last, 3, first, guards._qnorm(msg))


def times(issue, rows):
    i = guards.guard_times([issue], rows)[0]
    return i.get("first_seen"), i.get("last_seen")


class IssueTimes(IsolatedTestCase):
    def test_first_and_last_over_all_rows_of_the_issue(self):
        rows = [row("web1", "nginx", at("10:00"), at("11:00"), "upstream timed out"), row("web1", "nginx", at("08:30"), at("09:00"), "connection reset"),
                row("web2", "nginx", at("01:00"), at("23:00"), "upstream timed out")]
        self.assertEqual(times({"title": "nginx errors", "hosts": ["web1"], "evidence": "web1 | nginx"}, rows), ("2026-12-24T08:30:00Z", "2026-12-24T11:00:00Z"))

    def test_quoted_lines_win_over_other_lines_of_the_same_source(self):
        """2026-12-25: a cAdvisor indulasi uzenete (egy masodperc) es a mas, egesz nap ismetlodo sorai azonos azonositoval jonnek."""
        rows = [row("web1", "cadvisor", at("08:26"), at("08:26"), 'Registration of the podman container factory failed: Get "http://x"'),
                row("web1", "cadvisor", at("06:40"), at("22:00"), "failed to collect filesystem stats - rootDiskErr: could not stat")]
        i = {"title": "Container Runtime Failure (cadvisor)", "hosts": ["web1"], "evidence": "9x Registration of the podman container factory failed...; 9x other"}
        self.assertEqual(times(i, rows), ("2026-12-24T08:26:00Z", "2026-12-24T08:26:00Z"))

    def test_several_quotes_without_the_source_name_are_found_on_the_right_host_only(self):
        """2026-12-25: a modell tobb uzenetet idezett, a kontener neve nelkul."""
        msg = 'E1224 08:26:02 factory.go:221] Registration of the {} container factory failed: Get "http://x"'
        rows = [row("web1", "cadvisor", at("08:26"), at("08:26"), msg.format("crio")), row("web2", "cadvisor", at("01:00"), at("02:00"), msg.format("crio"))]
        i = {"title": "Container Runtime Failure", "hosts": ["web1"],
             "evidence": "9x Registration of the crio container factory failed...; 9x Registration of the podman container factory failed..."}
        self.assertEqual(times(i, rows), ("2026-12-24T08:26:00Z", "2026-12-24T08:26:00Z"))

    def test_no_matching_line_or_unknown_time_gives_no_time(self):
        i = {"title": "nginx errors", "hosts": ["web1"], "evidence": "web1 | nginx"}
        self.assertEqual(times(i, []), (None, None))
        self.assertEqual(times(i, [row("web1", "nginx", None, None, "upstream timed out")]), (None, None))

    def test_a_time_written_by_the_model_is_not_trusted(self):
        i = {"title": "nginx errors", "hosts": ["web1"], "evidence": "web1 | nginx", "first_seen": "1999-01-01T00:00:00Z", "last_seen": "x"}
        self.assertEqual(times(i, []), (None, None))


def digest(**over):
    return {"kind": "digest", "summary": "2 issue(s): [medium] NAS down; [medium] Runtime failure.", "guard_notes": [], "all_clear": False, "model": "m",
            "window": "2026-12-24T06:30:02Z..2026-12-25T06:30:02Z",
            "issues": [{"title": "NAS down", "severity": "medium", "hosts": ["web1"], "first_seen": "2026-12-24T06:40:50Z", "last_seen": "2026-12-25T06:20:50Z"},
                       {"title": "Runtime failure", "severity": "medium", "hosts": [], "first_seen": "2026-12-24T08:26:02Z", "last_seen": "2026-12-24T08:26:02Z"}], **over}


class MessageTimes(IsolatedTestCase):
    def setUp(self):
        p = mock.patch.object(notify, "_zone", lambda: CET)
        p.start()
        self.addCleanup(p.stop)

    def text(self, r):
        return re.sub(r"</?b>", "", html.unescape(notify.build_notification(r)["pushover"]["message"]))

    def test_digest_shows_the_period_and_the_time_of_every_issue(self):
        self.assertEqual(self.text(digest()), "Period: 24 Dec 07:30 – 25 Dec 07:30\n\n🟠 NAS down (web1)\n\u200324 Dec 07:40 – 25 Dec 07:20\n"
                                              "🟠 Runtime failure\n\u200324 Dec 09:26, once")

    def test_a_real_summary_stays(self):
        self.assertIn("\n\nThe NAS restarted.\n\nIssues:\n🟠 NAS down", self.text(digest(summary="The NAS restarted.")))

    def test_dropping_the_repeated_list_keeps_what_the_list_does_not_say(self):
        t = self.text(digest(summary="2 hosts restarted. 2 issue(s): [medium] NAS down; [medium, resolved] Runtime failure (3 known issue(s) left out)."))
        self.assertIn("\n\n2 hosts restarted. 3 known issue(s) left out.\n\nIssues:", t)
        self.assertNotIn("[medium", t)

    def test_resolved_issue_is_marked(self):
        d = digest()
        d["issues"][1]["status"] = "resolved"
        self.assertTrue(self.text(d).endswith("24 Dec 09:26, once, resolved"))
        d["issues"][1].update(first_seen=None, last_seen=None)
        self.assertTrue(self.text(d).endswith("Runtime failure\n\u2003resolved"))

    def test_same_day_is_written_once_and_a_missing_time_leaves_no_line(self):
        d = digest()
        d["issues"][0]["last_seen"] = "2026-12-24T09:05:00Z"
        d["issues"][1].pop("first_seen")
        self.assertTrue(self.text(d).endswith("\u200324 Dec 07:40 – 10:05\n🟠 Runtime failure"))

    def test_incident_has_a_time_line_and_keeps_its_summary(self):
        i = {"title": "NAS restarted", "severity": "high", "hosts": ["nas1"], "first_seen": "2026-12-24T18:59:01Z", "last_seen": "2026-12-24T19:02:00Z"}
        r = digest(kind="incident", issues=[i], summary="1 issue(s): [high] NAS restarted.")
        self.assertEqual(self.text(r), "Host: nas1\nTime: 24 Dec 19:59 – 20:02\n\n1 issue(s): [high] NAS restarted.")

    def test_long_message_with_times_stays_within_the_limit(self):
        i = {**digest()["issues"][0], "title": "&" * 300, "hosts": ["<" * 80] * 3, "status": "resolved"}
        for kind in ("digest", "incident"):
            m = notify.build_notification(digest(kind=kind, summary="x" * 3000, issues=[i] * 6, side_issues=[i] * 6))["pushover"]["message"]
            self.assertLessEqual(len(m), 1024)
            self.assertEqual(m.count("<b>"), m.count("</b>"))
            self.assertGreaterEqual(m.count("x"), notify.MIN_SUMMARY - 6)
            self.assertIn("24 Dec", m)


class Zone(IsolatedTestCase):
    def setUp(self):
        saved = core.CFG.get("NOTIFY_TZ")
        self.addCleanup(core.CFG.__setitem__, "NOTIFY_TZ", saved)

    def test_default_and_unknown_zone_are_utc_and_say_so(self):
        for name in ("UTC", "", "No/Such_Zone", "../etc/passwd"):
            core.CFG["NOTIFY_TZ"] = name
            m = notify.build_notification(digest())["pushover"]["message"]
            self.assertIn("24 Dec 06:30 – 25 Dec 06:30 UTC", m)

    def test_named_zone_follows_daylight_saving(self):
        core.CFG["NOTIFY_TZ"] = "Europe/Budapest"
        try:
            zoneinfo.ZoneInfo("Europe/Budapest")
        except zoneinfo.ZoneInfoNotFoundError:
            self.skipTest("no time zone database on this machine")
        self.assertEqual(notify._span("2026-12-24T06:00:00Z", "2026-12-24T07:00:00Z"), "24 Dec 07:00 – 08:00")
        self.assertEqual(notify._span("2026-07-24T06:00:00Z", "2026-07-24T07:00:00Z"), "24 Jul 08:00 – 09:00")


if __name__ == "__main__":
    unittest.main()
