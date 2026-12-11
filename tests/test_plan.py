"""Dry-run provisioning planner: ordering, conflict policy, selection, private output."""
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest

from plan import PlanRefused, build_plan, summary, write_private
import synthetic

ROOT = Path(__file__).resolve().parent.parent


class PlanTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.db = synthetic.make_miab(self.dir / "users.sqlite")
        self.api = synthetic.make_target(self.dir / "api")

    def by_object(self, plan):
        return {(a["op"], a["object"]): a for a in plan["actions"]}

    def test_full_plan_statuses(self):
        plan = build_plan(self.db, self.api)
        a = self.by_object(plan)
        self.assertFalse(plan["executable"])
        self.assertEqual(a["create_domain", "one.invalid"]["status"], "exists_skip")
        self.assertEqual(a["create_domain", "two.invalid"]["status"], "proposed")
        self.assertEqual(a["create_domain", "two.invalid"]["params"]["maxquota"], "OPERATOR_INPUT_MIB")
        self.assertNotIn(("create_domain", "split.invalid"), a)
        self.assertNotIn(("create_domain", "alias.invalid"), a)
        self.assertEqual(a["create_alias_domain", "alias.invalid"]["reason"],
                         "alias_domain_points_elsewhere_on_target")
        self.assertEqual(a["create_mailbox", "alpha@one.invalid"]["status"], "exists_skip")
        bravo = a["create_mailbox", "bravo@one.invalid"]
        self.assertEqual((bravo["status"], bravo["params"]["quota"], bravo["params"]["active"]),
                         ("proposed", 500, 2))
        self.assertEqual(bravo["params"]["password"], "GENERATE_UNUSABLE_AT_APPLY_NEVER_STORED")
        self.assertEqual(a["create_mailbox", "charlie@one.invalid"]["reason"],
                         "quota_exceeds_target_domain_limit")
        self.assertEqual(a["create_mailbox", "delta@two.invalid"]["reason"], "bare_bytes_rounded_up")
        self.assertEqual(a["create_mailbox", "delta@two.invalid"]["params"]["quota"], 1)
        self.assertEqual(a["create_mailbox", "echo@two.invalid"]["reason"], "quota_invalid")
        self.assertEqual(a["create_alias", "@one.invalid"]["reason"], "target_alias_differs")
        self.assertEqual(a["create_alias", "sales@one.invalid"]["status"], "conflict")
        self.assertEqual(a["create_alias", "@split.invalid"]["reason"], "multi_target_domain_alias_unsupported")
        self.assertEqual(a["create_alias", "bravo@one.invalid"]["reason"], "alias_address_is_a_mailbox")
        self.assertEqual(a["create_alias", "empty@two.invalid"]["reason"], "empty_destination")
        team = a["create_alias", "team@two.invalid"]
        self.assertEqual((team["status"], team["reason"]), ("blocked", "dependency_not_ready"))
        self.assertEqual(team["params"]["sender_allowed"], 0)
        acl = a["edit_mailbox_sender_acl", "alpha@one.invalid|team@two.invalid"]
        self.assertEqual(acl["status"], "blocked")
        self.assertIn(team["id"], acl["requires"])
        self.assertEqual(sorted(plan["plan_blockers"]), ["destination_only_mailboxes", "domain_aliases"])
        for action in plan["actions"]:
            for req in action["requires"]:
                self.assertLess(req, action["id"], "dependencies must precede dependents")
        text = json.dumps(plan)
        for secret in ("$6$", "synthhash", "synthblf", "PLAIN-MD5", "mfa-secret"):
            self.assertNotIn(secret, text)

    def test_unlimited_quota_needs_acl_and_fits(self):
        api = synthetic.make_target(self.dir / "api2", {
            "domain_all.json": [{"domain_name": "one.invalid", "max_quota_for_mbox": 0, "active": 1}],
            "mailbox_all.json": {}, "alias_all.json": {}, "alias_domain_all.json": {}})
        a = self.by_object(build_plan(self.db, api, domains=["one.invalid"]))
        alpha = a["create_mailbox", "alpha@one.invalid"]
        self.assertEqual((alpha["status"], alpha["params"]["quota"], alpha["params"]["requires_acl"]),
                         ("proposed", 0, "unlimited_quota"))
        self.assertEqual(a["create_mailbox", "charlie@one.invalid"]["params"]["quota"], 2048)
        alias_dom = a["create_alias_domain", "alias.invalid"]
        self.assertEqual(alias_dom["status"], "proposed")
        self.assertEqual(alias_dom["params"]["target_domain"], "one.invalid")
        self.assertEqual(a["create_alias", "@one.invalid"]["status"], "proposed")
        self.assertEqual(a["create_alias", "sales@one.invalid"]["params"]["goto"],
                         "alpha@one.invalid,bravo@one.invalid")

    def test_domain_selection(self):
        plan = build_plan(self.db, self.api, domains=["TWO.invalid"])
        objects = {a["object"] for a in plan["actions"]}
        self.assertEqual(objects, {"two.invalid", "delta@two.invalid", "echo@two.invalid",
                                   "team@two.invalid", "empty@two.invalid",
                                   "alpha@one.invalid|team@two.invalid"})
        self.assertEqual(plan["selection"]["domains"], ["two.invalid"])

    def test_account_selection(self):
        plan = build_plan(self.db, self.api, accounts=["bravo@one.invalid"])
        objects = {(a["op"], a["object"]) for a in plan["actions"]}
        self.assertEqual(objects, {("create_domain", "one.invalid"),
                                   ("create_mailbox", "bravo@one.invalid"),
                                   ("create_alias", "bravo@one.invalid")})

    def test_snapshot_fingerprints_change(self):
        before = build_plan(self.db, self.api)["snapshots"]
        (self.api / "alias_all.json").write_text("{}")
        after = build_plan(self.db, self.api)["snapshots"]
        self.assertEqual(before["source_db"], after["source_db"])
        self.assertNotEqual(before["target_aliases"], after["target_aliases"])

    def test_summary_has_no_identities(self):
        text = json.dumps(summary(build_plan(self.db, self.api)))
        for sentinel in synthetic.SENTINELS:
            self.assertNotIn(sentinel, text)

    def test_private_write(self):
        out = self.dir / "plan.json"
        plan = build_plan(self.db, self.api)
        write_private(plan, out)
        self.assertEqual(stat.S_IMODE(os.stat(out).st_mode), 0o600)
        self.assertEqual(json.loads(out.read_text())["actions"], plan["actions"])
        with self.assertRaises(FileExistsError):
            write_private(plan, out)

    def test_refuses_git_worktree(self):
        (self.dir / "repo" / ".git").mkdir(parents=True)
        (self.dir / "repo" / "reports").mkdir()
        with self.assertRaises(PlanRefused):
            write_private(build_plan(self.db, self.api), self.dir / "repo" / "reports" / "plan.json")
        self.assertFalse((self.dir / "repo" / "reports" / "plan.json").exists())

    def run_cli(self, *args):
        return subprocess.run([sys.executable, str(ROOT / "plan.py"), *map(str, args)],
                              capture_output=True, text=True, cwd=ROOT)

    def test_cli(self):
        out = self.dir / "cli-plan.json"
        r = self.run_cli("--db", self.db, "--api-dir", self.api, "--out", out)
        self.assertEqual(r.returncode, 0, r.stderr)
        for sentinel in synthetic.SENTINELS:
            self.assertNotIn(sentinel, r.stdout)
        self.assertTrue(out.is_file())
        again = self.run_cli("--db", self.db, "--api-dir", self.api, "--out", out)
        self.assertEqual(again.returncode, 3)
        inside = self.run_cli("--db", self.db, "--api-dir", self.api, "--out", ROOT / "reports" / "x.json")
        self.assertEqual(inside.returncode, 3)
        self.assertFalse((ROOT / "reports" / "x.json").exists())
        bad = self.run_cli("--db", str(self.db) + "private", "--api-dir", self.api, "--out", self.dir / "n.json")
        self.assertEqual((bad.returncode, bad.stdout), (2, ""))
        self.assertNotIn(self.tmp.name, bad.stderr)


if __name__ == "__main__":
    unittest.main()
