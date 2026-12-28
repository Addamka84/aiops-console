"""alpha.21: egy elfogadott javaslat visszavonasa (Undo): csak a sajat valtoztatasa megy vissza, a kesobbiek maradnak."""
import datetime as dt
import os
import sys
import unittest

from _base import IsolatedTestCase

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "src"))
os.environ["KNOWN_FILE"] = os.path.join(HERE, "fixtures", "known.json")

from fastapi.testclient import TestClient  # noqa: E402

import console  # noqa: E402
import core  # noqa: E402
import runtime  # noqa: E402
import supervisor  # noqa: E402
from store import Store, StoreError  # noqa: E402

A = {"Authorization": "Bearer a-token"}
O = {"Authorization": "Bearer o-token"}  # noqa: E741
R = {"Authorization": "Bearer r-token"}


def ki(kid, note="n", match=None):
    return {"id": kid, "note": note, "match": match or f"{kid}-very-specific-text"}


class Base(IsolatedTestCase):
    def setUp(self):
        self.rt = runtime.Runtime(Store())
        self.rt.bootstrap()
        self.st = self.rt.store
        self.c = TestClient(console.create_app(self.rt, tokens={"read": "r-token", "operator": "o-token", "admin": "a-token"}))

    def known(self):
        return self.st.current("known")["content"]

    def approved(self, patch):
        r = self.c.post("/api/v1/proposals", headers=R, json={"key": "known", "comment": "x", "patch": patch})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(self.c.post(f"/api/v1/proposals/{r.json()['id']}/approve", headers=A).status_code, 200)
        return r.json()["id"]

    def undo(self, pid, hdr=A):
        return self.c.post(f"/api/v1/proposals/{pid}/revert", headers=hdr)


class UndoTests(Base):
    def test_only_the_change_of_that_proposal_is_taken_back(self):
        before = self.known()
        bad = self.approved({"add_noise": ["bad-noise-pattern"]})
        self.approved({"add_noise": ["later-noise-pattern"], "add_known_issues": [ki("later")]})
        r = self.undo(bad)
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual((r.json()["status"], r.json()["rev"]), ("reverted", self.st.revision_id("known")))
        now = self.known()
        self.assertEqual(now["noise"], before["noise"] + ["later-noise-pattern"])
        self.assertIn("later", [k["id"] for k in now["known_issues"]])

    def test_state_who_and_when_are_kept_and_audited(self):
        pid = self.approved({"add_noise": ["bad-noise-pattern"]})
        self.undo(pid)
        p = self.c.get(f"/api/v1/proposals/{pid}", headers=R).json()
        self.assertEqual((p["status"], p["decided_by"], p["reverted_by"]), ("reverted", "admin", "admin"))
        self.assertTrue(p["reverted_ts"] and p["decided_ts"])
        self.assertIn("proposal.revert", [a["action"] for a in self.c.get("/api/v1/audit", headers=A).json()])
        self.assertEqual([x["id"] for x in self.c.get("/api/v1/proposals?status=reverted", headers=R).json()], [pid])

    def test_a_removal_is_undone_too(self):
        rx = self.known()["noise"][0]
        pid = self.approved({"remove_noise": [rx]})
        self.assertNotIn(rx, self.known()["noise"])
        self.assertEqual(self.undo(pid).status_code, 200)
        self.assertIn(rx, self.known()["noise"])

    def test_already_rolled_back_only_the_state_changes(self):
        rev = self.st.revision_id("known")
        pid = self.approved({"add_noise": ["bad-noise-pattern"]})
        self.st.rollback("known", rev, "admin")
        last = self.st.revision_id("known")
        r = self.undo(pid)
        self.assertEqual((r.status_code, r.json()["rev"]), (200, None), r.text)
        self.assertEqual(self.st.revision_id("known"), last)
        self.assertEqual(self.st.proposal(pid)["status"], "reverted")

    def test_an_item_edited_since_is_a_conflict_and_nothing_changes(self):
        pid = self.approved({"add_known_issues": [ki("mine")]})
        doc = self.known()
        next(k for k in doc["known_issues"] if k["id"] == "mine")["note"] = "edited by hand"
        rev = self.st.put("known", doc, "admin", "edit")
        r = self.undo(pid)
        self.assertEqual(r.status_code, 409, r.text)
        self.assertIn("id=mine", r.text)
        self.assertIn("History", r.text)
        self.assertEqual((self.st.revision_id("known"), self.st.proposal(pid)["status"]), (rev, "approved"))

    def test_an_edited_item_that_was_deleted_since_is_a_conflict(self):
        self.approved({"add_known_issues": [ki("mine")]})
        pid = self.approved({"remove_known_issue_ids": ["mine"], "add_known_issues": [ki("mine", "second")]})
        self.approved({"remove_known_issue_ids": ["mine"]})
        self.assertEqual(self.undo(pid).status_code, 409)
        self.assertNotIn("mine", [k["id"] for k in self.known()["known_issues"]])

    def test_a_modified_item_already_put_back_by_hand_is_not_a_conflict(self):
        self.approved({"add_known_issues": [ki("mine")]})
        pid = self.approved({"remove_known_issue_ids": ["mine"], "add_known_issues": [ki("mine", "second")]})
        self.approved({"remove_known_issue_ids": ["mine"], "add_known_issues": [ki("mine")]})
        r = self.undo(pid)
        self.assertEqual((r.status_code, r.json().get("rev")), (200, None), r.text)

    def test_the_revision_before_is_gone(self):
        pid = self.approved({"add_noise": ["bad-noise-pattern"]})
        self.st.db.execute("DELETE FROM config_rev WHERE id=?", (self.st.proposal(pid)["base_rev"],))
        r = self.undo(pid)
        self.assertEqual(r.status_code, 409, r.text)
        self.assertIn("no longer kept", r.text)

    def test_only_an_approved_proposal_and_only_an_admin(self):
        pid = self.approved({"add_noise": ["bad-noise-pattern"]})
        self.assertEqual((self.undo(pid, R).status_code, self.undo(pid, O).status_code), (403, 403))
        self.assertEqual(self.undo(pid).status_code, 200)
        self.assertEqual(self.undo(pid).status_code, 409)
        self.assertEqual(self.undo(9999).status_code, 404)
        p2 = self.st.add_proposal("known", self.known(), "t", "x", self.st.revision_id("known"))
        self.assertEqual(self.undo(p2).status_code, 409)

    def test_the_result_is_validated(self):
        pid = self.approved({"add_noise": ["bad-noise-pattern"]})

        def refuse(key, doc):
            raise runtime.DocError(["refused"])
        with self.assertRaises(runtime.DocError):
            self.st.revert(pid, "admin", validate=refuse)
        self.assertEqual(self.st.proposal(pid)["status"], "approved")
        self.assertIn("bad-noise-pattern", self.known()["noise"])


class EnabledRule(Base):
    def test_a_rule_enabled_with_the_approval_is_removed(self):
        cur = (self.st.current("rules") or {"content": {}})["content"]
        base = self.st.revision_id("rules")
        rule = {"id": "WatchX", "enabled": False}
        doc = dict(cur, rules=list(cur.get("rules", [])) + [rule])
        pid = self.st.add_proposal("rules", doc, "supervisor", "draft", base)
        self.st.decide(pid, True, "admin")
        on = dict(doc, rules=[dict(r, enabled=True) if r["id"] == "WatchX" else r for r in doc["rules"]])
        self.st.put("rules", on, "admin", "enabled with the approval")
        self.st.revert(pid, "admin")
        self.assertNotIn("WatchX", [r["id"] for r in self.st.current("rules")["content"].get("rules", [])])
        self.assertRaises(StoreError, self.st.revert, pid, "admin")


class AroundTests(Base):
    def test_the_supervisor_treats_it_like_a_rejection(self):
        """30 napig nem jon ujra ugyanaz (ujjlenyomat), utana igen."""
        now = core.utcnow()
        f = {"task": "noise", "title": "t", "detail": "d", "severity": "low", "regex": "some-noise-pattern", "refs": [], "ref_texts": ["h | u | some-noise-pattern"]}
        made, _ = supervisor.make_proposals(self.st, [f], now)
        self.assertEqual(len(made), 1)
        self.st.decide(made[0]["id"], True, "admin")
        self.st.revert(made[0]["id"], "admin")
        self.assertEqual(supervisor.make_proposals(self.st, [f], now)[0], [])
        later = now + dt.timedelta(days=supervisor.REJECTED_COOLDOWN_DAYS + 1)
        self.assertEqual(len(supervisor.make_proposals(self.st, [f], later)[0]), 1)

    def test_trends_count_it_separately(self):
        from unittest import mock
        self.undo(self.approved({"add_noise": ["bad-noise-pattern"]}))
        with mock.patch.object(console.vlogs, "vl_query", return_value=[]):
            b = self.c.get("/api/v1/stats/trends?days=30", headers=R).json()["buckets"]
        self.assertEqual([sum(x[k] for x in b) for k in ("proposals", "reverted", "approved", "pending")], [1, 1, 0, 0])


if __name__ == "__main__":
    unittest.main()
