"""alpha.21: a modellhivas (system + user prompt, nyers valasz) megorzese es megtekintese."""
import json
import os
import sys
import unittest
from unittest import mock

from _base import IsolatedTestCase

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "src"))
os.environ["KNOWN_FILE"] = os.path.join(HERE, "fixtures", "known.json")

from fastapi.testclient import TestClient  # noqa: E402

import console  # noqa: E402
import core  # noqa: E402
import jobs  # noqa: E402
import knownrules  # noqa: E402
import prefilter  # noqa: E402
import runtime  # noqa: E402
import settings  # noqa: E402
from store import Store  # noqa: E402

H = {r: {"Authorization": f"Bearer {r}-token"} for r in ("read", "operator", "admin")}
RAW = json.dumps({"summary": "raw text password=hunter2secret", "all_clear": True, "issues": []})
ID = "incident-2026-12-28T10:00:00Z"


class Pool:
    def __init__(self):
        self.ep = {"url": "http://192.0.2.1:11434"}

    def pick(self):
        return self.ep

    def answered(self, ep):
        pass

    def mark_down(self, ep, why):
        pass

    no_answer = mark_down


class RecordTests(IsolatedTestCase):
    def run_job(self, record, raw=RAW, **kw):
        ev = []
        with mock.patch.object(prefilter, "collect", return_value={s: [] for s in "abcde"}), \
                mock.patch.object(prefilter, "build_input", return_value="THE INPUT"), \
                mock.patch.object(jobs.alertev, "review_stats", return_value={}), mock.patch.object(jobs.vlogs, "vl_insert", ev.extend), \
                mock.patch.object(jobs, "should_notify", return_value=False), mock.patch.object(jobs, "RECORD_CALL", record), \
                mock.patch.object(jobs.llm, "ollama_chat", return_value={"message": {"content": raw}, "done_reason": "stop"}) as chat:
            res = jobs.run_job({"kind": "digest", "window_from": "2026-12-28T05:00:00Z", "window_to": "2026-12-28T06:00:00Z"},
                               knownrules.Known(data={"context": ["fact one"]}), Pool(), **kw)
        return res, ev, chat

    def test_exactly_what_the_model_got_and_answered(self):
        got = []
        res, ev, chat = self.run_job(got.append)
        self.assertEqual((res, len(got)), ("done", 1))
        c = got[0]
        self.assertEqual((c["system"], c["user"]), chat.call_args.args[1:3])
        self.assertIn("fact one", c["system"])
        self.assertEqual((c["id"], c["kind"], c["model"], c["endpoint"]), (ev[0]["id"], "digest", core.CFG["MODEL"], "http://192.0.2.1:11434"))
        self.assertIn("raw text", c["answer"])
        self.assertNotIn("hunter2secret", c["answer"])                 # a nyers valasz is atmegy a titokszuron
        self.assertEqual(core.STATUS["last_digest"]["id"], c["id"])     # a Status oldal ezzel keri le

    def test_a_failing_store_never_breaks_the_job(self):
        def boom(call):
            raise RuntimeError("disk full")
        self.assertEqual(self.run_job(boom)[0], "done")

    def test_dry_run_and_replay_are_not_recorded(self):
        got = []
        with mock.patch("builtins.print"):
            self.run_job(got.append, dry_run=True)
        self.run_job(got.append, replay=True)
        self.assertEqual(got, [])


class StoreTests(IsolatedTestCase):
    def call(self, cid):
        return {"id": cid, "kind": "incident", "model": "m", "endpoint": "e", "system": "S", "user": "U", "answer": "A"}

    def test_round_trip_and_overwrite(self):
        s = Store()
        s.llm_call_add(self.call(ID))
        s.llm_call_add(dict(self.call(ID), user="U2"))
        self.assertEqual({k: s.llm_call(ID)[k] for k in ("system", "user", "answer", "model")}, {"system": "S", "user": "U2", "answer": "A", "model": "m"})
        self.assertIsNone(s.llm_call("incident-2026-01-01T00:00:00Z"))

    def test_prune_by_age_and_zero_deletes_everything(self):
        s = Store()
        s.llm_call_add(self.call(ID))
        s.llm_call_add(self.call("digest-2026-12-01T00:00:00Z"))
        s.db.execute("UPDATE llm_calls SET ts='2026-01-01T00:00:00Z' WHERE id LIKE 'digest%'")
        self.assertEqual(s.llm_prune(30), 1)
        self.assertIsNotNone(s.llm_call(ID))
        self.assertEqual(s.llm_prune(0), 1)
        self.assertIsNone(s.llm_call(ID))

    def test_the_service_records_only_when_switched_on_and_prunes(self):
        import aiops
        s = Store()
        rec = aiops.call_recorder(s)
        with mock.patch.dict(core.CFG, {"PROMPT_KEEP_DAYS": 0}):
            rec(self.call(ID))
            self.assertIsNone(s.llm_call(ID))
        with mock.patch.dict(core.CFG, {"PROMPT_KEEP_DAYS": 30}):
            rec(self.call(ID))
            self.assertIsNotNone(s.llm_call(ID))
            aiops.prune_calls(s, force=True)
            self.assertIsNotNone(s.llm_call(ID))
        with mock.patch.dict(core.CFG, {"PROMPT_KEEP_DAYS": 0}):
            aiops.prune_calls(s)                               # a kikapcsolas azonnal torol, nem var a napi takaritasra
            self.assertIsNone(s.llm_call(ID))


class ApiTests(IsolatedTestCase):
    def setUp(self):
        self.rt = runtime.Runtime(Store())
        self.rt.bootstrap()
        self.c = TestClient(console.create_app(self.rt, tokens={r: f"{r}-token" for r in H}))
        self.rt.store.llm_call_add({"id": ID, "kind": "incident", "model": "m", "endpoint": "e", "system": "S", "user": "U", "answer": "A"})

    def get(self, role, rid=ID):
        return self.c.get(f"/api/v1/runs/{rid}/llm-call", headers=H[role])

    def test_operator_and_admin_only(self):
        self.assertEqual(self.get("read").status_code, 403)
        for role in ("operator", "admin"):
            r = self.get(role)
            self.assertEqual(r.status_code, 200, r.text)
            self.assertEqual([r.json()[k] for k in ("system", "user", "answer")], ["S", "U", "A"])
            self.assertEqual(r.headers["cache-control"], "no-store")

    def test_missing_and_bad_ids(self):
        r = self.get("operator", "digest-2026-12-01T00:00:00Z")
        self.assertEqual(r.status_code, 404)
        self.assertIn("not stored", r.text)
        self.assertEqual(self.get("operator", "bogus").status_code, 422)

    def test_setting(self):
        for v, ok in ((0, True), (90, True), (91, False), (-1, False)):
            self.assertEqual(settings.validate({"PROMPT_KEEP_DAYS": v})[1] == [], ok, v)
        self.assertEqual(core.CFG["PROMPT_KEEP_DAYS"], 30)


if __name__ == "__main__":
    unittest.main()
