"""P1/6: schema version and migrations, the audit hash chain, its copy to VictoriaLogs and the verify endpoint."""
import os
import shutil
import sqlite3
import sys
import tempfile
import unittest
from unittest import mock

from _base import IsolatedTestCase

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))
from fastapi.testclient import TestClient  # noqa: E402

import aiops  # noqa: E402
import vlogs  # noqa: E402
import console  # noqa: E402
import runtime  # noqa: E402
import store as store_mod  # noqa: E402
from store import Store, StoreError  # noqa: E402

OLD_AUDIT = "CREATE TABLE audit (id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL, detail TEXT NOT NULL)"


class TmpDir(IsolatedTestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="aiops-schema-")
        self.path = os.path.join(self.dir, "console.db")

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def old_db(self, rows=3, version=0):
        """A database as alpha.45 left it: no hash column, user_version 0."""
        db = sqlite3.connect(self.path)
        db.execute(OLD_AUDIT)
        for i in range(rows):
            db.execute("INSERT INTO audit (ts, actor, action, detail) VALUES (?,?,?,?)", (f"2026-11-30T10:00:0{i}Z", "admin", "config.put.known", f"rev {i}"))
        db.execute(f"PRAGMA user_version = {version}")
        db.commit()
        db.close()

    def close(self, s):
        s.db.close()


class Migrations(TmpDir):
    def test_new_database_gets_the_current_version_and_no_backup(self):
        s = Store(self.path)
        self.assertEqual(s.schema_version, store_mod.SCHEMA_VERSION)
        self.assertFalse(os.path.exists(self.path + f".pre-v{store_mod.SCHEMA_VERSION}"))
        self.close(s)

    def test_old_database_is_backed_up_then_migrated_and_the_chain_is_built(self):
        self.old_db(rows=3)
        s = Store(self.path)
        self.assertEqual(s.db.execute("PRAGMA user_version").fetchone()[0], store_mod.SCHEMA_VERSION)
        bak = self.path + f".pre-v{store_mod.SCHEMA_VERSION}"
        self.assertTrue(os.path.exists(bak))
        b = sqlite3.connect(bak)
        self.assertEqual((b.execute("PRAGMA user_version").fetchone()[0], b.execute("SELECT COUNT(*) FROM audit").fetchone()[0]), (0, 3))
        b.close()
        v = s.audit_verify()
        self.assertEqual((v["ok"], v["checked"]), (True, 3))
        s.audit("admin", "x", "after migration")                 # the chain continues from the migrated rows
        self.assertTrue(s.audit_verify()["ok"])
        self.close(s)
        s2 = Store(self.path)                                    # second start: nothing to migrate, the backup is not redone
        self.assertEqual(s2.schema_version, store_mod.SCHEMA_VERSION)
        self.assertTrue(s2.audit_verify()["ok"])
        self.close(s2)

    def test_failed_migration_rolls_back_and_stops_the_start(self):
        self.old_db(rows=2)

        def boom(db):
            db.execute("ALTER TABLE audit ADD COLUMN hash TEXT NOT NULL DEFAULT ''")
            raise RuntimeError("disk full")
        with mock.patch.dict(store_mod.MIGRATIONS, {2: boom}):
            with self.assertRaises(StoreError) as cm:
                Store(self.path)
        self.assertIn("rolled back", str(cm.exception))
        db = sqlite3.connect(self.path)
        self.assertEqual(db.execute("PRAGMA user_version").fetchone()[0], 0)
        self.assertNotIn("hash", [r[1] for r in db.execute("PRAGMA table_info(audit)")])
        db.close()

    def test_newer_database_on_older_code_warns_but_runs(self):
        s = Store(self.path)
        s.db.execute("PRAGMA user_version = 99")
        s.db.commit()
        self.close(s)
        s = Store(self.path)
        self.assertEqual(s.schema_version, 99)
        self.assertIn("newer than this code", s.schema_warning)
        s.audit("admin", "still", "works")
        self.close(s)


class AuditChain(IsolatedTestCase):
    def setUp(self):
        self.s = Store(":memory:")
        for i in range(6):
            self.s.audit("admin", "act", f"entry {i}")

    def ids(self):
        return [r[0] for r in self.s.db.execute("SELECT id FROM audit ORDER BY id")]

    def test_intact_chain_verifies(self):
        self.assertEqual(self.s.audit_verify(), {"ok": True, "checked": 6, "first_id": 1, "last_id": 6, "broken": []})

    def test_edited_row_breaks_the_chain_at_that_row(self):
        self.s.db.execute("UPDATE audit SET detail='nothing to see' WHERE id=3")
        self.assertEqual(self.s.audit_verify()["broken"], [3])

    def test_edited_row_with_recomputed_hash_breaks_the_next_row(self):
        prev = self.s.db.execute("SELECT hash FROM audit WHERE id=2").fetchone()[0]
        r = self.s.db.execute("SELECT ts, actor, action FROM audit WHERE id=3").fetchone()
        self.s.db.execute("UPDATE audit SET detail='forged', hash=? WHERE id=3", (store_mod.audit_hash(prev, r[0], r[1], r[2], "forged"),))
        self.assertEqual(self.s.audit_verify()["broken"], [4])

    def test_deleted_row_in_the_middle_breaks_the_chain(self):
        self.s.db.execute("DELETE FROM audit WHERE id=4")
        self.assertEqual(self.s.audit_verify()["broken"], [5])

    def test_time_based_pruning_of_the_oldest_rows_is_not_a_break(self):
        self.s.db.execute("DELETE FROM audit WHERE id <= 2")
        v = self.s.audit_verify()
        self.assertEqual((v["ok"], v["first_id"], v["checked"]), (True, 3, 4))

    def test_hook_receives_each_entry_with_its_hash(self):
        got = []
        self.s.on_audit = got.append
        self.s.audit("admin", "config.put.known", "rev 9")
        self.assertEqual(got[0]["hash"], self.s.audit_head()["hash"])
        self.assertEqual(got[0]["action"], "config.put.known")

    def test_hook_failure_does_not_stop_the_write(self):
        self.s.on_audit = lambda ev: 1 / 0
        self.s.audit("admin", "x", "y")
        self.assertEqual(self.s.audit_verify()["checked"], 7)


class AuditCopy(IsolatedTestCase):
    def setUp(self):
        self.s = Store(":memory:")
        self.s.on_audit = aiops.queue_audit

    def test_events_are_shipped_redacted_and_the_queue_empties(self):
        self.s.audit("admin", "config.put.settings", "rev 3: webhook https://x.example/api?token=supersecretvalue123")
        sent = []
        with mock.patch.object(vlogs, "vl_insert", side_effect=lambda evs, timeout=None: sent.extend(evs)):
            aiops.flush_audit(self.s)
        audit_evs = [e for e in sent if e["kind"] == "audit"]
        self.assertEqual(len(audit_evs), 1)
        self.assertNotIn("supersecretvalue123", audit_evs[0]["_msg"])
        self.assertEqual(audit_evs[0]["hash"], self.s.audit_head()["hash"])
        self.assertEqual(aiops.AUDIT_OUT, [])
        self.assertEqual([e["hash"] for e in sent if e["kind"] == "audit_anchor"], [self.s.audit_head()["hash"]])

    def test_first_anchor_is_written_right_away_even_on_a_freshly_booted_host(self):
        # the monotonic clock counts from boot: on a CI runner it can be well under an hour (alpha.46 tag build, 2026-12-01)
        self.s.audit("admin", "a", "b")
        sent = []
        with mock.patch.object(aiops.time, "monotonic", return_value=5.0), \
                mock.patch.object(vlogs, "vl_insert", side_effect=lambda evs, timeout=None: sent.extend(evs)):
            aiops.flush_audit(self.s)
        self.assertEqual(len([e for e in sent if e["kind"] == "audit_anchor"]), 1)

    def test_vl_failure_keeps_the_queue_for_the_next_round(self):
        self.s.audit("admin", "a", "b")
        with mock.patch.object(vlogs, "vl_insert", side_effect=OSError("down")):
            aiops.flush_audit(self.s)
        self.assertEqual(len(aiops.AUDIT_OUT), 1)

    def test_anchor_at_most_hourly_and_only_when_the_head_moved(self):
        self.s.audit("admin", "a", "b")
        anchors = []
        ins = lambda evs, timeout=None: anchors.extend(e for e in evs if e["kind"] == "audit_anchor")  # noqa: E731
        with mock.patch.object(vlogs, "vl_insert", side_effect=ins):
            aiops.flush_audit(self.s)
            self.s.audit("admin", "c", "d")
            aiops.flush_audit(self.s)                    # within the hour: no second anchor
            aiops._AUDIT_ANCHOR["last"] -= aiops.AUDIT_ANCHOR_S + 1
            aiops.flush_audit(self.s)                    # an hour later, head moved: anchor
            aiops._AUDIT_ANCHOR["last"] -= aiops.AUDIT_ANCHOR_S + 1
            aiops.flush_audit(self.s)                    # head did not move: none
        self.assertEqual(len(anchors), 2)


class VerifyEndpoint(IsolatedTestCase):
    def setUp(self):
        self.rt = runtime.Runtime(Store())
        self.rt.bootstrap()
        self.c = TestClient(console.create_app(self.rt, tokens={"read": "r-token", "admin": "a-token"}))
        self.A = {"Authorization": "Bearer a-token"}

    def test_admin_only_and_reports_missing_anchors(self):
        self.assertEqual(self.c.get("/api/v1/audit/verify", headers={"Authorization": "Bearer r-token"}).status_code, 403)
        head = self.rt.store.audit_head()
        anchors = [{"_time": "t1", "audit_id": str(head["id"]), "hash": head["hash"]},
                   {"_time": "t2", "audit_id": str(head["id"]), "hash": "0" * 64}]          # the second was rewritten
        with mock.patch.object(vlogs, "vl_query", return_value=anchors):
            r = self.c.get("/api/v1/audit/verify", headers=self.A).json()
        self.assertTrue(r["local"]["ok"])
        self.assertEqual(r["anchors"]["checked"], 2)
        self.assertEqual(r["anchors"]["missing"], [{"time": "t2", "audit_id": head["id"]}])
        self.assertFalse(r["ok"])

    def test_status_shows_the_schema_version(self):
        s = self.c.get("/api/v1/status", headers=self.A).json()
        self.assertEqual(s["db"]["schema_version"], store_mod.SCHEMA_VERSION)


if __name__ == "__main__":
    unittest.main()
