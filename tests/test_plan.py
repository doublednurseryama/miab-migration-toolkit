"""Dry-run provisioning planner: ordering, conflict policy, selection, private output."""
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import compat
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

    @mock.patch.object(compat, "VERIFIED_IMPORT_SCHEMES", frozenset())  # pin the unverified path
    def test_full_plan_statuses(self):
        plan = build_plan(self.db, self.api)
        a = self.by_object(plan)
        self.assertFalse(plan["executable"])
        self.assertEqual(a["create_domain", "one.invalid"]["status"], "exists_skip")
        self.assertEqual(a["create_domain", "two.invalid"]["status"], "needs_decision")
        self.assertEqual(a["create_domain", "two.invalid"]["params"]["maxquota"], "OPERATOR_INPUT_MIB")
        self.assertEqual(a["create_domain", "two.invalid"]["params"]["restart_sogo"], 1)  # required for DAV/EAS
        self.assertNotIn(("create_domain", "split.invalid"), a)
        self.assertNotIn(("create_domain", "alias.invalid"), a)
        self.assertEqual(a["create_alias_domain", "alias.invalid"]["reason"],
                         "alias_domain_points_elsewhere_on_target")
        self.assertEqual(a["create_mailbox", "alpha@one.invalid"]["status"], "exists_skip")
        bravo = a["create_mailbox", "bravo@one.invalid"]
        self.assertEqual((bravo["status"], bravo["params"]["quota"], bravo["params"]["active"]),
                         ("needs_verification", 500, 2))
        self.assertEqual(bravo["reason"], "hash_scheme_not_lab_verified")
        self.assertEqual((bravo["params"]["credential"], bravo["params"]["force_pw_update"],
                          bravo["params"]["imap_access"], bravo["params"]["smtp_access"]),
                         ("preserve_source_hash", 1, 0, 0))
        self.assertEqual(bravo["params"]["password"], "SOURCE_HASH_AT_APPLY_NEVER_IN_PLAN")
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

    @mock.patch.object(compat, "VERIFIED_IMPORT_SCHEMES", frozenset())  # pin the unverified path
    def test_unlimited_quota_needs_acl_and_fits(self):
        api = synthetic.make_target(self.dir / "api2", {
            "domain_all.json": [{"domain_name": "one.invalid", "max_quota_for_mbox": 0, "active": 1}],
            "mailbox_all.json": {}, "alias_all.json": {}, "alias_domain_all.json": {}})
        a = self.by_object(build_plan(self.db, api, domains=["one.invalid"]))
        alpha = a["create_mailbox", "alpha@one.invalid"]
        self.assertEqual((alpha["status"], alpha["params"]["quota"], alpha["params"]["requires_acl"]),
                         ("needs_verification", 0, "unlimited_quota"))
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

    def test_existing_alias_domain_requires_active_state(self):
        record = {"alias_domain": "alias.invalid", "target_domain": "one.invalid"}
        snapshot = self.api / "alias_domain_all.json"
        for active, expected in ((1, "exists_skip"), ("1", "exists_skip"), (0, "conflict"),
                                 (None, "conflict"), (2, "conflict")):
            with self.subTest(active=active):
                snapshot.write_text(json.dumps([dict(record, active=active)]))
                action = self.by_object(build_plan(self.db, self.api))[
                    "create_alias_domain", "alias.invalid"]
                self.assertEqual(action["status"], expected)
                checks = compat.report(self.db, self.api)["checks"]
                check = next(item for item in checks if item["check"] == "domain_aliases")
                self.assertEqual(check["matching_on_target"], int(expected == "exists_skip"))
                self.assertEqual(check["conflicting_target"], int(expected == "conflict"))
                if expected == "conflict":
                    self.assertEqual(action["reason"], "alias_domain_active_state_differs")
                    self.assertEqual(check["status"], "blocker")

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

    def test_policy_inputs_and_readiness(self):
        import json as _j
        from unittest import mock
        import compat, plan as plan_mod
        from plan import load_inputs, validate_plan
        from policy import load_policy
        pol = self.dir / "policy.json"
        pol.write_text(_j.dumps({"accounts": {"BRAVO@one.invalid": "service",
                                              "delta@two.invalid": {"class": "shared", "rotation_plan_ref": "x"}},
                                 "patterns": [{"match": "echo@*", "class": "service"}]}))
        inp = self.dir / "inputs.json"
        inp.write_text(_j.dumps({"domains": {"two.invalid": {"maxquota_mib": 1024, "defquota_mib": 512,
                                                             "quota_mib": 4096, "mailboxes": 10, "aliases": 20}}}))
        with mock.patch.object(compat, "VERIFIED_IMPORT_SCHEMES", frozenset({"SHA512-CRYPT"})):
            p = build_plan(self.db, self.api, policy=load_policy(pol), inputs=load_inputs(inp))
        a = self.by_object(p)
        self.assertEqual(a["create_domain", "two.invalid"]["status"], "proposed")
        self.assertEqual(a["create_domain", "two.invalid"]["params"]["maxquota"], 1024)
        self.assertEqual(a["create_domain", "two.invalid"]["params"]["restart_sogo"], 1)
        bravo = a["create_mailbox", "bravo@one.invalid"]
        self.assertEqual((bravo["status"], bravo["reason"], bravo["params"]["account_class"],
                          bravo["params"]["force_pw_update"]),
                         ("needs_decision", "service_account_requires_coordinated_rotation", "service", 0))
        self.assertNotIn("imap_access", bravo["params"])
        delta = a["create_mailbox", "delta@two.invalid"]
        self.assertEqual(delta["params"]["account_class"], "shared")
        self.assertEqual(a["create_mailbox", "echo@two.invalid"]["params"]["account_class"], "service")
        self.assertEqual(p["readiness"]["ready"], False)
        self.assertIn("plan_blockers", p["readiness"]["problems"])
        self.assertNotIn("unresolved_operator_input", p["readiness"]["problems"])
        broken = {"actions": [{"id": 1, "status": "proposed", "requires": [2], "params": {}},
                              {"id": 2, "status": "proposed", "requires": [1], "params": {}},
                              {"id": 3, "status": "proposed", "requires": [9], "params": {"q": "OPERATOR_INPUT"}}],
                  "snapshots": {"source_db": "x", "target_domains": None}}
        probs = validate_plan(broken)["problems"]
        for key in ("dependency_cycle", "dangling_dependency", "dependency_not_before_dependent",
                    "unresolved_operator_input", "incomplete_snapshot_fingerprints"):
            self.assertIn(key, probs)
        for bad in ({"domains": {"x.invalid": {"maxquota_mib": 10}}},
                    {"domains": {"x.invalid": {"maxquota_mib": 10, "defquota_mib": 20, "quota_mib": 30,
                                               "mailboxes": 1, "aliases": 1}}}, [1]):
            inp.write_text(_j.dumps(bad))
            with self.assertRaises(ValueError):
                load_inputs(inp)
        pol.write_text(_j.dumps({"accounts": {"a@b.invalid": "superuser"}}))
        with self.assertRaises(ValueError):
            load_policy(pol)

    def test_existing_target_equivalence(self):
        api = synthetic.make_target(self.dir / "eq", {
            "mailbox_all.json": [{"username": "alpha@one.invalid", "quota": 5, "active": 1, "messages": 0}],
            "alias_all.json": [
                {"address": "sales@one.invalid", "goto": "alpha@one.invalid,bravo@one.invalid",
                 "sender_allowed": 0, "active": 1},
                {"address": "team@two.invalid", "goto": "delta@two.invalid", "active": 1}]})
        a = self.by_object(build_plan(self.db, api))
        self.assertEqual(a["create_mailbox", "alpha@one.invalid"]["reason"], "existing_mailbox_quota_differs")
        self.assertEqual(a["create_alias", "sales@one.invalid"]["reason"], "target_alias_sender_differs")
        self.assertEqual(a["create_alias", "team@two.invalid"]["status"], "needs_verification")


if __name__ == "__main__":
    unittest.main()
