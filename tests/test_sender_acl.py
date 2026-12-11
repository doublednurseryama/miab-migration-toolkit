"""Send-as permission inventory, planning and drift review (synthetic only)."""
import json
import tempfile
import unittest
from pathlib import Path

import synthetic
from plan import InputError, build_plan, load_inputs, summary
from target_inventory import summarize, target_facts

ALPHA, TEAM = "alpha@one.invalid", "team@two.invalid"
KEY = ("edit_mailbox_sender_acl", f"{ALPHA}|{TEAM}")
TEAM_ALIAS = {"address": TEAM, "goto": "delta@two.invalid", "sender_allowed": 0, "active": 1, "is_catch_all": 0}


class SenderAclTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.db = synthetic.make_miab(self.dir / "users.sqlite")
        self.n = 0

    def target(self, acl=None, team_alias=None):
        self.n += 1
        alpha = {"username": ALPHA, "quota": 0, "active": 1, "domain": "one.invalid", "messages": 5}
        if acl is not None:
            alpha["sender_acl"] = acl
        # The alias and its domain already exist on the target, so the send-as action depends only on them.
        over = {"mailbox_all.json": [alpha],
                "domain_all.json": [{"domain_name": d, "max_quota_for_mbox": 0, "active": 1}
                                    for d in ("one.invalid", "two.invalid")],
                "alias_all.json": [team_alias or TEAM_ALIAS]}
        return synthetic.make_target(self.dir / f"api{self.n}", over)

    @staticmethod
    def actions(plan):
        return {(a["op"], a["object"]): a for a in plan["actions"]}

    def test_unknown_target_acl_needs_verification_and_is_reported(self):
        plan = build_plan(self.db, self.target())
        a = self.actions(plan)[KEY]
        self.assertEqual((a["status"], a["reason"]), ("needs_verification", "target_sender_acl_unknown"))
        self.assertIn({"mailbox": ALPHA, "finding": "target_sender_acl_unknown"}, plan["sender_acl_review"])

    def test_missing_permission_is_proposed_as_union(self):
        a = self.actions(build_plan(self.db, self.target(acl=[])))[KEY]
        self.assertEqual(a["status"], "proposed")
        self.assertEqual(a["params"], {"mailbox": ALPHA, "add_sender_acl": TEAM, "apply": "union_preserve_existing"})

    def test_present_or_covered_permission_is_skipped(self):
        for acl in ([TEAM], ["@two.invalid"], ["*"], [TEAM.upper()]):
            a = self.actions(build_plan(self.db, self.target(acl=acl)))[KEY]
            self.assertEqual((a["status"], a["reason"]), ("exists_skip", "already_permitted_on_target"), acl)

    def test_target_only_permission_is_preserved_not_removed(self):
        plan = build_plan(self.db, self.target(acl=[TEAM, "@other.invalid"]))
        self.assertIn({"mailbox": ALPHA, "entry": "@other.invalid", "finding": "target_only_permission",
                       "decision": "preserve"}, plan["sender_acl_review"])
        self.assertFalse(any(a["op"] == "remove_mailbox_sender_acl" for a in plan["actions"]))

    def test_only_an_approved_removal_becomes_an_action(self):
        inputs = {"domains": {}, "sender_acl_remove": [{"mailbox": ALPHA, "entry": "@other.invalid"},
                                                       {"mailbox": ALPHA, "entry": "gone@one.invalid"}]}
        plan = build_plan(self.db, self.target(acl=[TEAM, "@other.invalid"]), inputs=inputs)
        removes = [a for a in plan["actions"] if a["op"] == "remove_mailbox_sender_acl"]
        self.assertEqual(len(removes), 1)
        self.assertEqual(removes[0]["params"], {"mailbox": ALPHA, "remove_sender_acl": "@other.invalid",
                                                "apply": "read_remove_write"})
        self.assertEqual(removes[0]["reason"], "operator_approved_removal")
        findings = {(r.get("entry"), r["finding"], r.get("decision")) for r in plan["sender_acl_review"]}
        self.assertIn(("@other.invalid", "target_only_permission", "remove_approved"), findings)
        self.assertIn(("gone@one.invalid", "approved_removal_not_present", "none"), findings)
        # The permission the source still needs is never removed, even when listed.
        inputs["sender_acl_remove"] = [{"mailbox": ALPHA, "entry": TEAM}]
        plan = build_plan(self.db, self.target(acl=[TEAM]), inputs=inputs)
        self.assertFalse(any(a["op"] == "remove_mailbox_sender_acl" for a in plan["actions"]))

    def test_conflicting_alias_blocks_its_permission(self):
        other = dict(TEAM_ALIAS, goto="elsewhere@two.invalid")
        acts = self.actions(build_plan(self.db, self.target(acl=[], team_alias=other)))
        self.assertEqual(acts["create_alias", TEAM]["status"], "conflict")
        self.assertEqual(acts[KEY]["status"], "blocked")

    def test_existing_alias_still_gets_its_permission_checked(self):
        acts = self.actions(build_plan(self.db, self.target(acl=[])))
        self.assertEqual(acts["create_alias", TEAM]["status"], "exists_skip")
        self.assertEqual(acts[KEY]["status"], "proposed")

    def test_summary_has_counts_only(self):
        plan = build_plan(self.db, self.target(acl=[TEAM, "@other.invalid"]))
        s = json.dumps(summary(plan))
        self.assertIn('"target_only_permission:preserve": 1', s)
        for sentinel in synthetic.SENTINELS:
            self.assertNotIn(sentinel, s)

    def test_inventory_counts_entries_only_when_known(self):
        self.assertEqual(summarize(target_facts(self.target(acl=[TEAM, "*"])))["sender_acl_entries"], 2)
        self.assertIsNone(summarize(target_facts(self.target()))["sender_acl_entries"])
        self.assertIsNone(target_facts(self.target(acl="bogus"))["mailboxes"][ALPHA]["sender_acl"])

    def test_inputs_validate_removals(self):
        good = self.dir / "in.json"
        good.write_text(json.dumps({"domains": {}, "sender_acl_remove": [{"mailbox": "A@x.invalid", "entry": "*"}]}))
        self.assertEqual(load_inputs(good)["sender_acl_remove"], [{"mailbox": "a@x.invalid", "entry": "*"}])
        for bad in ([{"mailbox": "a@x.invalid"}], [{"mailbox": "a", "entry": ""}], {"mailbox": "a", "entry": "b"},
                    [{"mailbox": "a", "entry": "b", "extra": 1}]):
            good.write_text(json.dumps({"domains": {}, "sender_acl_remove": bad}))
            with self.assertRaises(InputError):
                load_inputs(good)
        self.assertEqual(load_inputs(None), {"domains": {}, "sender_acl_remove": []})


if __name__ == "__main__":
    unittest.main()
