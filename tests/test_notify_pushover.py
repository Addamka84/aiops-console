"""Pushover mint elsodleges ertesitesi csatorna, Home Assistant tartalekkal (docs/pushover-terv.md, 2. lepes)."""
import json
import os
import sys
import threading
import unittest
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from unittest import mock
from _base import IsolatedTestCase

HERE = os.path.dirname(os.path.abspath(__file__))
os.environ.setdefault("STATE_FILE", os.path.join(os.environ.get("TEMP", "/tmp"), "aiops-test-state.json"))
sys.path.insert(0, os.path.join(HERE, "..", "src"))
import core  # noqa: E402
import lifecycle  # noqa: E402
import notify  # noqa: E402

KEYS = ("PUSHOVER_USER_KEY", "PUSHOVER_TOKEN", "PUSHOVER_API_URL", "HA_WEBHOOK_URL", "NOTIFY_TIMEOUT")
USER, TOKEN = "u-secret-user-key", "a-secret-app-token"


class Server:
    """Helyi HTTP-szerver: minden kerest feljegyez, es sorban a megadott valaszkodokat adja (az utolso ismetlodik)."""

    def __init__(self, *codes, body=b'{"status":1}'):
        self.got, self.codes = [], list(codes) or [200]
        outer = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                raw = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("utf-8")
                form = "json" not in (self.headers.get("Content-Type") or "")
                outer.got.append({k: v[0] for k, v in urllib.parse.parse_qs(raw).items()} if form else json.loads(raw))
                code = outer.codes.pop(0) if len(outer.codes) > 1 else outer.codes[0]
                self.send_response(code)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self.srv = HTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self.srv.server_port}/x"
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()


def payload(**over):
    return {"kind": "incident", "severity": "high", "title": "AIOps incident: high", "message": "NAS leállt: árvíztűrő\n- [high] NFS",
            "issue_count": 1, "all_clear": False, "model": "m", **over}


class PushoverTests(IsolatedTestCase):
    def setUp(self):
        self._saved = {k: core.CFG.get(k, "") for k in KEYS}
        self.addCleanup(core.CFG.update, self._saved)
        self.sleeps = []
        p = mock.patch.object(lifecycle, "sleep", lambda s: self.sleeps.append(s) or False)
        p.start()
        self.addCleanup(p.stop)

    def use(self, push=None, ha=None):
        core.CFG.update(NOTIFY_TIMEOUT=2, HA_WEBHOOK_URL=ha.url if ha else "", PUSHOVER_USER_KEY=USER if push else "",
                        PUSHOVER_TOKEN=TOKEN if push else "", PUSHOVER_API_URL=push.url if push else "http://127.0.0.1:9/never")
        for s in (push, ha):
            if s:
                self.addCleanup(s.close)
        return push, ha

    def test_pushover_is_used_and_home_assistant_stays_silent(self):
        push, ha = self.use(Server(200), Server(200))
        self.assertTrue(notify.send_notification(payload()))
        self.assertEqual(ha.got, [])
        self.assertEqual(push.got, [{"token": TOKEN, "user": USER, "title": "AIOps incident: high", "priority": "0",
                                     "message": "NAS leállt: árvíztűrő\n- [high] NFS"}])
        self.assertEqual((core.STATUS["last_notify"]["ok"], core.STATUS["last_notify"]["channel"]), (True, "pushover"))

    def test_without_pushover_home_assistant_gets_the_same_json_as_before(self):
        _, ha = self.use(None, Server(200))
        self.assertTrue(notify.send_notification(payload()))
        self.assertEqual(ha.got, [payload()])
        self.assertEqual(core.STATUS["last_notify"]["channel"], "home_assistant")

    def test_half_configured_pushover_is_not_used(self):
        push, ha = self.use(Server(200), Server(200))
        core.CFG["PUSHOVER_TOKEN"] = ""
        self.assertEqual(notify.channels(), ["home_assistant"])
        self.assertTrue(notify.send_notification(payload()))
        self.assertEqual((len(push.got), len(ha.got)), (0, 1))

    def test_no_severity_wakes_the_user(self):
        push, _ = self.use(Server(200))
        for sev in core.SEVERITIES:
            notify.send_notification(payload(severity=sev))
        self.assertLessEqual(max(int(g["priority"]) for g in push.got), 0)
        self.assertFalse(any("retry" in g or "expire" in g for g in push.got))

    def test_low_incident_is_silent_but_the_digest_and_the_test_are_not(self):
        push, _ = self.use(Server(200))
        for kind, sev in (("incident", "low"), ("incident", "info"), ("digest", "info"), ("test", "info")):
            notify.send_notification(payload(kind=kind, severity=sev))
        self.assertEqual([g["priority"] for g in push.got], ["-1", "-1", "0", "0"])

    def test_long_text_is_cut_to_the_api_limits_and_empty_text_is_replaced(self):
        push, _ = self.use(Server(200))
        notify.send_notification(payload(title="ű" * 400, message="á" * 3000))
        notify.send_notification(payload(message=""))
        self.assertEqual((len(push.got[0]["title"]), len(push.got[0]["message"])), (250, 1024))
        self.assertEqual(push.got[1]["message"], "AIOps incident: high")

    def test_client_error_is_not_repeated_and_falls_back(self):
        """A 4xx ismetlese IP-tiltast hozhat; az uzenet a Home Assistanton megy ki."""
        push, ha = self.use(Server(400), Server(200))
        self.assertTrue(notify.send_notification(payload()))
        self.assertEqual((len(push.got), ha.got), (1, [payload()]))
        self.assertEqual((core.STATUS["last_notify"]["ok"], core.STATUS["last_notify"]["channel"]), (True, "home_assistant"))

    def test_server_error_is_repeated_once_after_at_least_five_seconds(self):
        push, ha = self.use(Server(500, 200), Server(200))
        self.assertTrue(notify.send_notification(payload()))
        self.assertEqual((len(push.got), len(ha.got)), (2, 0))
        self.assertGreaterEqual(self.sleeps[0], 5)

    def test_unreachable_pushover_falls_back(self):
        push, ha = self.use(Server(200), Server(200))
        core.CFG["PUSHOVER_API_URL"] = "http://127.0.0.1:9/never"
        self.assertTrue(notify.send_notification(payload()))
        self.assertEqual(len(ha.got), 1)

    def test_refused_in_the_response_body_counts_as_failure(self):
        push, ha = self.use(Server(200, body=b'{"status":0}'), Server(200))
        self.assertTrue(notify.send_notification(payload()))
        self.assertEqual(len(ha.got), 1)

    def test_all_channels_failing_returns_false_and_leaks_no_secret(self):
        self.use(Server(400), Server(500))
        with mock.patch.object(notify, "log") as lg:
            self.assertFalse(notify.send_notification(payload()))
        seen = repr(lg.call_args_list) + json.dumps(core.STATUS["last_notify"])
        self.assertFalse(core.STATUS["last_notify"]["ok"])
        for secret in (USER, TOKEN, core.CFG["HA_WEBHOOK_URL"]):
            self.assertNotIn(secret, seen)

    def test_pushover_alone_turns_notifications_on(self):
        self.use(Server(200))
        r = {"kind": "incident", "summary": "s", "issues": [{"title": "t", "severity": "high", "hosts": []}]}
        self.assertTrue(notify.should_notify(r))
        core.CFG["PUSHOVER_USER_KEY"] = ""
        self.assertFalse(notify.should_notify(r))

    def test_notify_test_names_the_channel(self):
        push, _ = self.use(Server(200))
        self.assertTrue(notify.notify_test())
        self.assertIn("Pushover", push.got[0]["message"])


if __name__ == "__main__":
    unittest.main()
