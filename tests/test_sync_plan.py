"""Dry-run sync plan: method choice, guards, quota fit, private output."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import compat
from plan import MIB, InputError, _fingerprint, build_plan
from policy import load_policy
from sync_plan import build_sync_plan, summary
import synthetic

ROOT = Path(__file__).resolve().parent.parent


def maildir(path, cur=1, tmp=0, size=10, uidlist=True):
    for sub in ("cur", "new", "tmp"):
        (path / sub).mkdir(parents=True, exist_ok=True)
    for i in range(cur):
        f = path / "cur" / f"m{i}:2,S"
        f.touch()
        os.truncate(f, size)  # sparse: large st_size without disk use
    for i in range(tmp):
        (path / "tmp" / f"t{i}").write_bytes(b"x")
    if uidlist:
        (path / "dovecot-uidlist").write_text("3 V1 N1\n")


class SyncPlanTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.db = synthetic.make_miab(self.dir / "users.sqlite")
        self.mail = self.dir / "mailboxes"
        maildir(self.mail / "one.invalid" / "alpha")
        maildir(self.mail / "one.invalid" / "bravo", size=600 * MIB)      # > 500M quota
        maildir(self.mail / "one.invalid" / "charlie", size=1900 * MIB, tmp=1, uidlist=False)
        maildir(self.mail / "one.invalid" / "foxtrot")                    # archived
        self.api = synthetic.make_target(self.dir / "api")
        self.open_api = synthetic.make_target(self.dir / "open", {
            "domain_all.json": [{"domain_name": "one.invalid", "max_quota_for_mbox": 0, "active": 1},
                                {"domain_name": "two.invalid", "max_quota_for_mbox": 0, "active": 1}],
            "mailbox_all.json": [{"username": "alpha@one.invalid", "quota": 0, "active": 1, "messages": 0}],
            "alias_all.json": {}, "alias_domain_all.json": {}})

    def items(self, plan):
        return {i["account"]: i for i in plan["accounts"]}

    @mock.patch.object(compat, "VERIFIED_IMPORT_SCHEMES", frozenset({"SHA512-CRYPT"}))
    def test_new_domain_needs_the_same_inputs_as_the_provisioning_plan(self):
        # Rehearsal run 48878893116: without operator inputs a new domain is needs_decision, so every
        # account on it was blocked in the sync plan while the provisioning plan (with inputs) was fine.
        db = synthetic.make_miab(self.dir / "new.sqlite", users=[
            ("zed@two.invalid", "{SHA512-CRYPT}$6$synthsalt$synthhash", "", "500M")], aliases=[], auto=[], mfa=[])
        maildir(self.mail / "two.invalid" / "zed")
        inputs = {"domains": {"two.invalid": {"maxquota_mib": 1024, "defquota_mib": 256, "quota_mib": 4096,
                                              "mailboxes": 10, "aliases": 10}}, "sender_acl_remove": []}
        without = self.items(build_sync_plan(db, self.api, self.mail, domains=["two.invalid"]))["zed@two.invalid"]
        self.assertEqual((without["status"], without["reasons"]), ("blocked", ["target_mailbox_not_ready"]))
        with_inputs = self.items(build_sync_plan(db, self.api, self.mail, domains=["two.invalid"], inputs=inputs,
                                                 policy=load_policy()))["zed@two.invalid"]
        self.assertEqual((with_inputs["status"], with_inputs["phases"][0]["method"]),
                         ("ready_for_review", "dsync_backup"))
        self.assertEqual(with_inputs["phases"][0]["transport"], "ssh-dsync-push")

    def test_approved_existing_finite_quota_conversion_sync_only(self):
        user = "one@existing.invalid"
        db = synthetic.make_miab(self.dir / "finite.sqlite", users=[
            (user, "{SHA512-CRYPT}$6$synthsalt$synthhash", "", "0")],
            aliases=[], auto=[], mfa=[])
        maildir(self.mail / "existing.invalid" / "one")
        api = synthetic.make_target(self.dir / "finite-target", {
            "domain_all.json": [{"domain_name": "existing.invalid",
                                 "max_quota_for_mbox": 15360 * MIB, "active": 1}],
            "mailbox_all.json": [{"username": user, "quota": 15360 * MIB,
                                  "active": 2, "messages": 0, "sender_acl": []}],
            "alias_all.json": [], "alias_domain_all.json": []})
        inputs = {"domains": {"existing.invalid": {"maxquota_mib": 15360,
                  "defquota_mib": 15360, "quota_mib": 204800, "mailboxes": 30, "aliases": 100}},
                  "unlimited_to_finite_mib": {user: 15360}}
        before = _fingerprint(db)
        without = self.items(build_sync_plan(db, api, self.mail))[user]
        self.assertEqual(without["status"], "blocked")
        p = build_sync_plan(db, api, self.mail, inputs=inputs)
        a = self.items(p)[user]
        self.assertEqual(a["status"], "ready_for_review")
        self.assertEqual(a["quota_bytes"], 15360 * MIB)
        self.assertEqual(a["phases"][0]["method"], "dsync_sync_one_way")
        self.assertEqual(p["confirmed_existing_finite_quotas_mib"], {user: 15360})
        self.assertEqual(p["snapshots"]["source_db"], before)
        self.assertEqual(_fingerprint(db), before)
        with self.assertRaises(InputError):
            build_plan(db, api, inputs=inputs)
        inputs["unlimited_to_finite_mib"][user] = 10240
        with self.assertRaises(InputError):
            build_sync_plan(db, api, self.mail, inputs=inputs)
        inputs["unlimited_to_finite_mib"][user] = 15360
        with self.assertRaises(InputError):
            build_sync_plan(db, api, self.mail, domains=["another.invalid"], inputs=inputs)

    def test_methods_and_guards(self):
        plan = build_sync_plan(self.db, self.api, self.mail)
        i = self.items(plan)
        self.assertFalse(plan["executable"])
        alpha = i["alpha@one.invalid"]
        self.assertEqual((alpha["status"], alpha["target"], alpha["target_messages"]),
                         ("ready_for_review", "exists", 5))
        self.assertEqual(alpha["phases"][0]["method"], "dsync_sync_one_way")
        self.assertTrue(all(p["method"] == "dsync_sync_one_way" for p in alpha["phases"][1:]))
        bravo = i["bravo@one.invalid"]
        self.assertEqual(bravo["status"], "needs_decision")
        self.assertIn("source_exceeds_quota", bravo["reasons"])
        self.assertEqual(bravo["phases"][0]["method"], "dsync_backup")
        self.assertIn("must not exist yet", bravo["phases"][0]["guard"][0])
        self.assertEqual(i["charlie@one.invalid"]["status"], "blocked")
        self.assertEqual(i["delta@two.invalid"]["reasons"],
                         ["target_mailbox_not_ready", "no_source_maildir"])
        self.assertEqual(plan["archived_maildirs_not_planned"], ["foxtrot@one.invalid"])
        self.assertIn("destination_only_mailboxes", plan["plan_blockers"])
        for item in plan["accounts"]:
            for phase in item["phases"]:
                self.assertNotIn(item["account"], phase["command_template"])
                self.assertEqual(phase["template_status"], "unverified")

    def test_existing_empty_target_and_warnings(self):
        plan = build_sync_plan(self.db, self.open_api, self.mail, domains=["one.invalid"])
        i = self.items(plan)
        self.assertEqual(i["alpha@one.invalid"]["phases"][0]["method"], "dsync_sync_one_way")
        self.assertIn("existing_empty_target_uses_one_way_sync", i["alpha@one.invalid"]["warnings"])
        charlie = i["charlie@one.invalid"]
        self.assertEqual(charlie["status"], "ready_for_review")
        self.assertEqual(charlie["quota_bytes"], 2048 * MIB)
        self.assertEqual(set(charlie["warnings"]), {"near_quota", "in_flight_deliveries_in_snapshot",
                                                    "no_dovecot_uidlist_uids_may_change"})
        self.assertEqual(set(i), {"alpha@one.invalid", "bravo@one.invalid", "charlie@one.invalid"})

    def test_unknown_target_count_never_backup(self):
        api = synthetic.make_target(self.dir / "nocount", {
            "mailbox_all.json": [{"username": "alpha@one.invalid", "quota": 0, "active": 1}]})
        alpha = self.items(build_sync_plan(self.db, api, self.mail))["alpha@one.invalid"]
        self.assertEqual(alpha["phases"][0]["method"], "dsync_sync_one_way")
        self.assertIn("target_message_count_unknown", alpha["warnings"])

    def test_summary_no_identities(self):
        s = summary(build_sync_plan(self.db, self.api, self.mail))
        self.assertEqual(s["accounts"], 5)
        self.assertEqual(s["archived_maildirs_not_planned"], 1)
        text = json.dumps(s)
        for sentinel in synthetic.SENTINELS + ["foxtrot"]:
            self.assertNotIn(sentinel, text)

    def test_cli(self):
        out = self.dir / "sync.json"
        run = lambda *a: subprocess.run([sys.executable, str(ROOT / "sync_plan.py"), *map(str, a)],
                                        capture_output=True, text=True, cwd=ROOT)
        r = run("--db", self.db, "--api-dir", self.api, "--mailboxes-root", self.mail, "--out", out)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(oct(out.stat().st_mode & 0o777), "0o600")
        for sentinel in synthetic.SENTINELS:
            self.assertNotIn(sentinel, r.stdout)
        self.assertEqual(run("--db", self.db, "--api-dir", self.api, "--mailboxes-root", self.mail,
                             "--out", out).returncode, 3)
        self.assertEqual(run("--db", self.db, "--api-dir", self.api, "--mailboxes-root", self.mail,
                             "--out", ROOT / "sync.json").returncode, 3)
        self.assertFalse((ROOT / "sync.json").exists())

    def test_personal_sieve_proposals(self):
        sieve = self.dir / "sieve"
        (sieve / "one.invalid" / "alpha").mkdir(parents=True)
        (sieve / "one.invalid" / "alpha" / "synthrules.sieve").write_text(
            'require ["fileinto", "x-synthcustom"];\nredirect "synthdest@two.invalid";\n')
        (sieve / "one.invalid" / "alpha" / "old.sieve").write_text("keep;")
        os.symlink("alpha/synthrules.sieve", sieve / "one.invalid" / "alpha.sieve")
        os.symlink("missing.sieve", sieve / "one.invalid" / "bravo.sieve")
        plan = build_sync_plan(self.db, self.open_api, self.mail, domains=["one.invalid"], sieve_root=sieve)
        i = {x["account"]: x for x in plan["accounts"]}
        alpha = i["alpha@one.invalid"]
        self.assertEqual((alpha["sieve"]["active_script"], alpha["sieve"]["personal_scripts"]), (True, 2))
        self.assertEqual(alpha["sieve"]["method"], "doveadm_sieve_put")
        self.assertIn("sieve_unrecognized_extension", alpha["warnings"])
        self.assertIn("sieve_redirect_review", alpha["warnings"])
        self.assertNotIn("alpha", alpha["sieve"]["command_template"])
        self.assertIn("sieve_active_link_broken", i["bravo@one.invalid"]["warnings"])
        self.assertFalse(i["bravo@one.invalid"]["sieve"]["active_script"])
        self.assertIsNone(i["charlie@one.invalid"]["sieve"])
        s = summary(plan)
        self.assertEqual(s["accounts_with_sieve_import"], 2)
        self.assertNotIn("synth", json.dumps(s))
        self.assertIsNone(build_sync_plan(self.db, self.open_api, self.mail)["accounts"][0]["sieve"])


if __name__ == "__main__":
    unittest.main()
