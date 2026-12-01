"""P1/5: structured (JSON) log lines, the text fallback, uvicorn's lines in the same format, and a source check on every log() call."""
import ast
import contextlib
import io
import json
import logging
import logging.config as logging_config
import os
import re
import sys
import unittest
from unittest import mock

from _base import IsolatedTestCase

SRC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src")
sys.path.insert(0, SRC)
import aiops  # noqa: E402

EVENT_RX = re.compile(r"^[a-z][a-z0-9_]*(\.[a-z0-9_]+)+$")


def capture(fn):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        fn()
    return [line for line in buf.getvalue().splitlines() if line]


class JsonLines(IsolatedTestCase):
    def setUp(self):
        aiops._log_last.clear()

    def test_one_json_object_per_line_with_event_level_and_fields(self):
        with mock.patch.object(aiops, "LOG_FORMAT", "json"):
            (line,) = capture(lambda: aiops.log("incident done (3.2s)", event="job.done", kind="incident", duration_ms=3200,
                                                 alert_key=None, ts="ignored"))
        rec = json.loads(line)
        self.assertEqual({k: rec[k] for k in ("level", "event", "msg", "kind", "duration_ms")},
                         {"level": "info", "event": "job.done", "msg": "incident done (3.2s)", "kind": "incident", "duration_ms": 3200})
        self.assertNotIn("alert_key", rec)                        # None fields are left out
        self.assertRegex(rec["ts"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")   # a field cannot overwrite the reserved keys

    def test_secrets_are_redacted_in_the_message_and_text_fields(self):
        with mock.patch.object(aiops, "LOG_FORMAT", "json"):
            (line,) = capture(lambda: aiops.log("call failed: Authorization: Bearer abcdefghijklmnop123456", event="x.y",
                                                 detail="url https://h.example/?token=supersecretvalue123"))
        self.assertNotIn("abcdefghijklmnop123456", line)
        self.assertNotIn("supersecretvalue123", line)

    def test_unknown_level_falls_back_to_info_and_repeated_key_is_written_once(self):
        with mock.patch.object(aiops, "LOG_FORMAT", "json"):
            lines = capture(lambda: [aiops.log("same", key="k1", event="a.b", level="loud") for _ in range(3)])
        self.assertEqual(len(lines), 1)
        self.assertEqual(json.loads(lines[0])["level"], "info")

    def test_text_format_keeps_the_old_readable_line(self):
        with mock.patch.object(aiops, "LOG_FORMAT", "text"):
            lines = capture(lambda: (aiops.log("all good", event="a.b"), aiops.log("disk failed", event="a.c", level="error")))
        self.assertRegex(lines[0], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ all good$")
        self.assertTrue(lines[1].endswith(" ERROR disk failed"))

    def test_uvicorn_records_use_the_same_format(self):
        f = aiops.LogFormatter()
        try:
            raise OSError("bind failed")
        except OSError:
            rec = logging.LogRecord("uvicorn.error", logging.ERROR, __file__, 1, "Exception in ASGI application", None, sys.exc_info())
        with mock.patch.object(aiops, "LOG_FORMAT", "json"):
            out = json.loads(f.format(rec))
        self.assertEqual((out["event"], out["level"], out["logger"], out["error"]), ("http.server", "error", "uvicorn.error", "OSError"))
        before = {n: (logging.getLogger(n).handlers[:], logging.getLogger(n).level, logging.getLogger(n).propagate) for n in ("uvicorn", "uvicorn.error")}
        logging_config.dictConfig(aiops.UVICORN_LOG_CONFIG)       # the config itself loads (the formatter is importable)
        self.assertIsInstance(logging.getLogger("uvicorn.error").handlers[0].formatter, aiops.LogFormatter)
        for n, (h, lv, pr) in before.items():                     # leave the logging setup as it was
            lg = logging.getLogger(n)
            lg.handlers[:], lg.level, lg.propagate = h, lv, pr


def _literal_values(node):
    """The possible values of a log argument if they are literals (also through `a if c else b`); None if not literal."""
    if isinstance(node, ast.Constant):
        return [node.value]
    if isinstance(node, ast.IfExp):
        a, b = _literal_values(node.body), _literal_values(node.orelse)
        return None if a is None or b is None else a + b
    return None


class SourceCheck(IsolatedTestCase):
    def calls(self):
        for fn in sorted(os.listdir(SRC)):
            if not fn.endswith(".py"):
                continue
            tree = ast.parse(open(os.path.join(SRC, fn), encoding="utf-8").read())
            for node in ast.walk(tree):
                if isinstance(node, ast.Call):
                    f = node.func
                    if (isinstance(f, ast.Name) and f.id == "log" and fn == "aiops.py") or \
                            (isinstance(f, ast.Attribute) and f.attr == "log" and isinstance(f.value, ast.Name) and f.value.id == "aiops"):
                        yield fn, node

    def test_every_log_call_names_an_event_and_a_valid_level(self):
        seen = 0
        for fn, node in self.calls():
            seen += 1
            kw = {k.arg: k.value for k in node.keywords}
            where = f"{fn}:{node.lineno}"
            self.assertIn("event", kw, f"{where}: log() without event=")
            ev = _literal_values(kw["event"])
            if ev is not None:                                     # f-strings (rules.sync.{state}) are allowed, literals are checked
                for v in ev:
                    self.assertRegex(v, EVENT_RX, f"{where}: event {v!r}")
            if "level" in kw:
                lv = _literal_values(kw["level"])
                self.assertIsNotNone(lv, f"{where}: level must be a literal")
                for v in lv:
                    self.assertIn(v, aiops.LOG_LEVELS, f"{where}: level {v!r}")
        self.assertGreater(seen, 60)                               # the check really walked the call sites


if __name__ == "__main__":
    unittest.main()
